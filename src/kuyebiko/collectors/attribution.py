"""Bounded optional telemetry. Host observations never enter root scoring."""

import time
from collections import defaultdict, deque
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import PureWindowsPath
from threading import RLock
from xml.etree.ElementTree import ParseError

from pydantic import BaseModel, ConfigDict

from kuyebiko.collectors.observations import (
    Feed,
    HostObservation,
    Mutation,
    ProcessIdentity,
    parse,
    subscription_spec,
)
from kuyebiko.collectors.windows.eventlog import Reader, Subscription
from kuyebiko.detection.advanced.contracts import SourceHealth
from kuyebiko.models.events import EventType


class AttributionState(StrEnum):
    CONFIRMED = "confirmed"
    CORRELATED = "correlated"
    UNKNOWN = "unknown"
    UNAVAILABLE = "unavailable"


class Attribution(BaseModel):
    model_config = ConfigDict(frozen=True)
    event_id: str
    state: AttributionState
    process: ProcessIdentity | None = None
    evidence_id: str | None = None


class Status(BaseModel):
    health: SourceHealth = SourceHealth.DISABLED
    error: int | str | None = None
    rejected: int = 0
    gaps: int = 0
    retries: int = 0
    last_poll_ns: int | None = None


class OptionalTelemetry:
    def __init__(self, feeds=(), *, factory=Subscription):
        self.enabled = frozenset(Feed(f) for f in feeds)
        self.factory = factory
        self._readers: dict[Feed, Reader] = {}
        self._lock = RLock()
        self._roots = []
        self._retry = {}
        self._files: deque[Mutation] = deque(maxlen=2048)
        self._host: deque[HostObservation] = deque(maxlen=128)
        self._seen = {}
        self.status = {f: Status() for f in Feed}
        self._running = False

    def start(self, roots):
        with self._lock:
            if self._running:
                raise RuntimeError("Already subscribed")
            self._roots = [
                (r.root_id, PureWindowsPath(r.resolved_path()), r.recursive)
                for r in roots
                if r.enabled
            ]
            self._host.clear()
            self._running = True
            for feed in self.enabled:
                self._open(feed, time.monotonic_ns())

    def _open(self, feed, clock):
        state = self.status[feed]
        if feed in self._retry:
            state.retries += 1
        try:
            self._readers[feed] = self.factory(*subscription_spec(feed))
            state.health = SourceHealth.UNKNOWN
            state.error = None
            state.last_poll_ns = None
            self._retry.pop(feed, None)
        except Exception as exc:
            self._failed(feed, exc, clock)

    def _failed(self, feed, exc, clock):
        self._retry[feed] = clock + 30_000_000_000
        state = self.status[feed]
        state.gaps += 1
        state.error = getattr(exc, "winerror", None) or type(exc).__name__
        state.health = (
            SourceHealth.UNSUPPORTED
            if isinstance(exc, NotImplementedError)
            else SourceHealth.UNAVAILABLE
        )
        if feed == Feed.FILES:
            self._files.clear()
        reader = self._readers.pop(feed, None)
        if reader:
            reader.close()

    def poll(self, *, now=None, clock=None):
        """Nonblocking bounded pull. Return roots needing late reevaluation."""
        changed = set()
        with self._lock:
            clock = time.monotonic_ns() if clock is None else clock
            now = now or datetime.now(UTC)
            while self._files and clock - self._files[0].observed_ns > 12_000_000_000:
                self._files.popleft()
            for feed, deadline in list(self._retry.items()):
                if clock >= deadline:
                    self._open(feed, clock)
            for feed, reader in list(self._readers.items()):
                state = self.status[feed]
                previous = state.health
                try:
                    records = reader.read(128)
                    state.last_poll_ns = clock
                    state.health = SourceHealth.HEALTHY
                    state.error = None
                    if len(records) >= 128:
                        state.health = SourceHealth.DEGRADED
                        state.error = "backlog"
                    for xml in records[:128]:
                        try:
                            record = parse(feed, xml, self._roots, now, clock)
                        except (ValueError, KeyError, ParseError, OverflowError):
                            state.rejected += 1
                            state.health = SourceHealth.DEGRADED
                            state.error = "invalid_or_late_record"
                            continue
                        if record is None or record.evidence_id in self._seen:
                            continue
                        self._seen[record.evidence_id] = None
                        if len(self._seen) > 4096:
                            self._seen.pop(next(iter(self._seen)))
                        queue = (
                            self._files if isinstance(record, Mutation) else self._host
                        )
                        if len(queue) == queue.maxlen:
                            state.gaps += 1
                            state.health = SourceHealth.DEGRADED
                            state.error = "capacity"
                        queue.append(record)
                        if isinstance(record, Mutation):
                            changed.add(record.root_id)
                except Exception as exc:
                    self._failed(feed, exc, clock)
                if feed == Feed.FILES and previous != state.health:
                    changed.update(r[0] for r in self._roots)
        return changed

    def drain_host(self):
        with self._lock:
            records = list(self._host)
            self._host.clear()
            return records

    def snapshot(self):
        with self._lock:
            return {
                feed.value: s.model_dump(mode="json") for feed, s in self.status.items()
            }

    def describe(self, context):
        with self._lock:
            health = self.status[Feed.FILES].health
            if (
                health == SourceHealth.HEALTHY
                and context.evaluated_monotonic_ns
                - (self.status[Feed.FILES].last_poll_ns or 0)
                > 2_000_000_000
            ):
                health = SourceHealth.DEGRADED
            index = defaultdict(list)
            if health == SourceHealth.HEALTHY:
                for item in self._files:
                    if item.root_id == context.root_id:
                        index[item.relative_path.lower(), item.action].append(item)
            # A record must identify exactly one watcher event and vice versa.
            candidates = {}
            uses = defaultdict(int)
            # Avoid a quadratic join when one busy path dominates a window.
            # Multiple candidate records are deliberately left unattributed.
            for event in context.events if index else ():
                if event.is_directory or event.event_type not in (
                    EventType.CREATED,
                    EventType.DELETED,
                ):
                    continue
                group = index.get((event.file_path.lower(), event.event_type), ())
                if len(group) != 1:
                    continue
                item = group[0]
                if (
                    abs((item.timestamp - event.timestamp_utc).total_seconds()) > 2
                    or abs(item.observed_ns - event.monotonic_ns) > 10_000_000_000
                ):
                    continue
                uses[item.evidence_id] += 1
                candidates[event.event_id] = item
            bound = []
            for key, item in candidates.items():
                if uses[item.evidence_id] == 1:
                    bound.append(
                        Attribution(
                            event_id=key,
                            state=AttributionState.CORRELATED,
                            process=item.process,
                            evidence_id=item.evidence_id,
                        )
                    )
            sources = self.snapshot()
            sources[Feed.FILES.value]["health"] = health.value
            return {
                "attribution_default": (
                    AttributionState.UNKNOWN
                    if health == SourceHealth.HEALTHY
                    else AttributionState.UNAVAILABLE
                ).value,
                "attributions": [a.model_dump(mode="json") for a in bound[:128]],
                "omitted_attributions": max(0, len(bound) - 128),
                "optional_sources": sources,
            }

    def close(self):
        with self._lock:
            for reader in self._readers.values():
                reader.close()
            self._readers.clear()
            self._files.clear()
            self._seen.clear()
            self._retry.clear()
            self._roots.clear()
            for feed in self.enabled:
                self.status[feed].health = SourceHealth.DISABLED
            self._running = False
