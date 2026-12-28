"""Single composition boundary for the Windows monitor and isolated replay."""

import threading
import time

from kuyebiko.collectors.attribution import OptionalTelemetry
from kuyebiko.collectors.normalizer import EventNormalizer
from kuyebiko.collectors.rename_correlator import RenameCorrelator
from kuyebiko.detection.engine import DetectionEngine
from kuyebiko.detection.multi_horizon import MultiHorizonSlidingWindow
from kuyebiko.models.events import EventSource
from kuyebiko.processing.deduplication import EventDeduplicator
from kuyebiko.processing.pipeline import EventPipeline

# Per-root ceiling, including headroom for the 30k paced stress profile.
HISTORY_LIMIT = 32768


class Runtime:
    """Evaluate batches on the worker and flush sparse tails on a timer or stop."""

    def __init__(
        self,
        *,
        replay=False,
        batch=256,
        capacity=10000,
        feeds=(),
        history_limit=HISTORY_LIMIT,
    ):
        self.telemetry = OptionalTelemetry(feeds)
        if replay and feeds:
            raise ValueError("Optional sources require live monitoring")
        self.engine = DetectionEngine(
            correlator=MultiHorizonSlidingWindow(
                max_events_per_horizon=dict.fromkeys(
                    ("short", "medium", "long"), history_limit
                )
            ),
            eval_interval_events=batch,
            batch_mutations=True,
            attribution=None if replay else self.telemetry,
            replay=replay,
        )
        self.engine.register_advanced_signals()
        self.pipeline = EventPipeline(
            consumer=self,
            queue_capacity=capacity,
            normalizer=EventNormalizer(
                RenameCorrelator(),
                source=EventSource.SIMULATOR if replay else EventSource.WINDOWS_WATCHER,
            ),
            deduplicator=EventDeduplicator(),
        )
        self._lock = threading.RLock()
        self._pending = {}
        self._loss = (0, 0, 0)
        self._degraded = False
        self._roots = set()
        self._healthy_since = None
        self._observed = set()

    def start(self, roots=()):
        roots = list(roots)
        if self.engine.replay == bool(roots):
            raise ValueError("Live monitoring requires roots and replay forbids them")
        if len(roots) > self.engine.correlator.root_limit:
            raise ValueError("Too many monitored roots")
        for root in roots:
            self.pipeline.register_root(root)
            self._roots.add(root.root_id)
        self.telemetry.start(roots)
        try:
            self.pipeline.start()
        except BaseException:
            self.telemetry.close()
            raise

    def _health(self):
        snapshot = self.pipeline.snapshot()
        loss = (
            snapshot.known_application_dropped,
            snapshot.kernel_overflow_count,
            snapshot.permanently_failed_events + snapshot.worker.normalization_failures,
        )
        degraded = (
            loss != self._loss
            or snapshot.failed_watchers > 0
            or snapshot.degraded_watchers > 0
            or snapshot.health == "error"
            or (
                self.pipeline.is_running
                and not self.engine.replay
                and snapshot.active_watchers != len(self._roots)
            )
        )
        now = time.monotonic_ns()
        if (
            degraded
            or not self.pipeline.is_running
            or (not self.engine.replay and snapshot.active_watchers != len(self._roots))
        ):
            self._healthy_since = None
        elif not self.engine.replay:
            if self._healthy_since is None:
                self._healthy_since = now
            for root in self._roots:
                if root in self._observed:
                    self.engine.correlator.attest_observation(
                        root, self._healthy_since, now
                    )
        if degraded or self._degraded:
            for root in self._roots:
                if degraded:
                    self.engine.correlator.record_gap(root, now)
                self.engine.set_root_telemetry_status(
                    root,
                    degraded,
                    "collection_gap" if degraded else None,
                    loss[1] != self._loss[1],
                )
                if degraded and root in self._observed:
                    self._pending.setdefault(root, time.monotonic_ns())
        self._loss = loss
        self._degraded = degraded
        return snapshot

    def handle_event(self, event, ordering=None):
        with self._lock:
            root = event.root_id
            if root not in self._roots:
                if (
                    not self.engine.replay
                    or len(self._roots) >= self.engine.correlator.root_limit
                ):
                    raise ValueError("Unregistered root or replay capacity exceeded")
                self._roots.add(root)
            if root not in self._pending:
                self._health()
            before = self.engine.get_latest_result(root)
            result = self.engine.process_event(event, ordering)
            self._observed.add(root)
            if result is before:
                self._pending[root] = event.monotonic_ns
            else:
                self._pending.pop(root, None)

    def flush(self):
        changed = self.telemetry.poll() if self.telemetry.enabled else set()
        with self._lock:
            for root in changed & self._observed:
                self._pending.setdefault(root, time.monotonic_ns())
            snapshot = self._health()
            for root, clock in list(self._pending.items()):
                self.engine.evaluate_root(root, clock)
                self._pending.pop(root)
            return snapshot

    def stop(self):
        try:
            self.pipeline.stop(timeout=60, drain=True)
            return self.flush()
        finally:
            self.telemetry.close()
