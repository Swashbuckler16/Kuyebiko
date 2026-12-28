"""Bounded local measurements using replay and a disposable incident store."""

import math
import time
import tracemalloc
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event

from kuyebiko.application.benchmark import peak_working_set
from kuyebiko.application.runtime import Runtime
from kuyebiko.application.simulator import Simulation, fixture
from kuyebiko.collectors.models import RawFileNotification, WindowsFileAction
from kuyebiko.core.config import KuyebikoSettings
from kuyebiko.storage.database import Database
from kuyebiko.storage.incidents import IncidentStore
from kuyebiko.storage.writer import IncidentWriter


def percentiles(values):
    samples = sorted(values)
    return {"n": len(samples)} | {
        f"p{p}": round(samples[math.ceil(len(samples) * p / 100) - 1], 3)
        if samples
        else None
        for p in (50, 95, 99)
    }


def workload(name, count, roots=1, delay=0.0, rate=None):
    saturation = name == "saturation"
    runtime = Runtime(replay=True, capacity=32 if saturation else 10000)
    pipeline = []
    evaluations = []
    results = []
    gate = Event()
    entered = Event()
    original = runtime.handle_event

    def timed_event(event, ordering=None):
        if saturation and not entered.is_set():
            entered.set()
            if not gate.wait(5):
                raise TimeoutError("Saturation barrier timed out")
        pipeline.append((time.monotonic_ns() - event.monotonic_ns) / 1e6)
        original(event, ordering)

    runtime.handle_event = timed_event
    evaluate = runtime.engine.evaluate_root

    def timed_evaluation(*args, **kwargs):
        start = time.perf_counter_ns()
        result = evaluate(*args, **kwargs)
        evaluations.append((time.perf_counter_ns() - start) / 1e6)
        results.append((result.is_telemetry_degraded, len(result.evaluation_errors)))
        return result

    runtime.engine.evaluate_root = timed_evaluation

    def submit(i):
        return runtime.pipeline.ingestor.ingest(
            RawFileNotification(
                root_id=f"r{i % roots}",
                relative_path=f"d{i % 13}/item{i}.txt",
                action=WindowsFileAction.MODIFIED,
                monotonic_ns=time.monotonic_ns(),
            )
        )

    runtime.start()
    backlog = []
    recovered = None
    started = time.perf_counter()
    cpu = time.process_time()
    try:
        if not count:
            time.sleep(2)
        for i in range(count):
            if rate and i % 100 == 0:
                time.sleep(max(0, started + i / rate - time.perf_counter()))
                if i and i % rate == 0:
                    backlog.append(runtime.pipeline.snapshot().current_queue_depth)
            submit(i)
            if saturation and i == 0 and not entered.wait(5):
                raise TimeoutError("Worker did not start")
            if delay:
                time.sleep(delay)
        if saturation:
            gate.set()
            deadline = time.monotonic() + 5
            while (
                runtime.pipeline.snapshot().current_queue_depth
                and time.monotonic() < deadline
            ):
                time.sleep(0.005)
            recovered = runtime.pipeline.snapshot().queue.last_recovered_at is not None
            probe = submit(count)
            recovered = recovered and probe == "accepted"
    finally:
        gate.set()
        stats = runtime.stop()
    elapsed = time.perf_counter() - started
    used = time.process_time() - cpu
    delivered = stats.worker.events_delivered
    if saturation:
        recovered = recovered and delivered == stats.ingestion.total_accepted
    return dict(
        name=name,
        roots=roots,
        capacity=stats.queue_capacity,
        submitted=count + int(saturation),
        delay_seconds=delay,
        target_per_second=rate,
        queue_depth_each_second=backlog,
        accepted=stats.ingestion.total_accepted,
        processed=delivered,
        dropped=stats.known_application_dropped,
        failed=stats.permanently_failed_events,
        peak_queue=stats.peak_queue_depth,
        queue_recovered=recovered,
        degraded_evaluations=sum(x for x, _ in results),
        evaluation_errors=sum(n for _, n in results),
        seconds=round(elapsed, 4),
        cpu_seconds=round(used, 4),
        cpu_percent_one_core=round(100 * used / elapsed, 2),
        processed_per_second=round(delivered / elapsed, 2),
        peak_working_set_bytes=peak_working_set(),
        pipeline_ms=percentiles(pipeline),
        evaluation_ms=percentiles(evaluations),
    )


class TimedStore(IncidentStore):
    async def record(self, result, context):
        key = await super().record(result, context)
        if key:
            self.committed = time.perf_counter_ns()
        return key


def latency(samples=20):
    commits = []
    notifications = []
    with TemporaryDirectory(prefix="kuyebiko-validation-") as folder:
        settings = KuyebikoSettings(
            _env_file=None, database_path=Path(folder) / "timing.db"
        )
        store = TimedStore(Database(settings))
        with IncidentWriter(store) as writer:
            for i in range(samples):
                records = fixture(
                    Simulation(scenario="mixed", seed=1700 + i)
                ).notifications
                runtime = Runtime(replay=True, batch=62)
                notified = []
                runtime.engine.add_evidence_listener(writer.submit)
                runtime.engine.add_listener(
                    lambda result, out=notified: out.append(time.perf_counter_ns())
                )
                runtime.start()
                try:
                    for item in records:
                        start = time.perf_counter_ns()
                        if runtime.pipeline.ingestor.ingest(item) != "accepted":
                            raise RuntimeError("Latency sample lost")
                finally:
                    runtime.stop()
                deadline = time.monotonic() + 5
                while getattr(store, "committed", 0) < start:
                    if time.monotonic() > deadline or writer.failures:
                        raise RuntimeError("No committed incident for timing sample")
                    time.sleep(0.002)
                if len(notified) != 1 or notified[0] < start:
                    raise RuntimeError("Unexpected evaluation boundary")
                notifications.append((notified[0] - start) / 1e6)
                commits.append((store.committed - start) / 1e6)
    return dict(
        scenario="phase11/mixed",
        batch=62,
        first_seed=1700,
        notification_ms=percentiles(notifications),
        commit_ms=percentiles(commits),
    )


def native_smoke():
    """Observe only harmless new documents inside a private disposable directory."""
    import sys

    if sys.platform != "win32":
        return None
    from kuyebiko.collectors.models import MonitoredRoot

    with TemporaryDirectory(prefix="kuyebiko-observation-") as folder:
        runtime = Runtime()
        results = []
        observed = set()
        runtime.engine.add_listener(results.append)
        runtime.engine.add_evidence_listener(
            lambda result, ctx: observed.update(e.file_path for e in ctx.events)
        )
        root = Path(folder)
        runtime.start([MonitoredRoot(root_id="smoke", path=root)])
        try:
            for i in range(12):
                with (root / f"note{i}.txt").open("x", encoding="utf8") as handle:
                    handle.write("Harmless observation fixture")
                time.sleep(0.05)
            time.sleep(0.5)
        finally:
            stats = runtime.stop()
        return dict(
            created=12,
            distinct_paths=len(observed),
            accepted=stats.ingestion.total_accepted,
            processed=stats.worker.events_delivered,
            dropped=stats.known_application_dropped,
            kernel_overflows=stats.kernel_overflow_count,
            decisions=[r.risk.severity for r in results if r.risk],
            degraded=any(r.is_telemetry_degraded for r in results),
        )


def profiles():
    workloads = [
        workload("idle", 0),
        workload("moderate", 250, delay=0.004),
        workload("sustained", 10000),
        workload("multi_root", 10000, roots=4),
        workload("paced", 30000, rate=2000),
        workload("saturation", 34),
    ]
    if tracemalloc.is_tracing():
        raise RuntimeError("Heap sample requires a fresh allocation tracer")
    tracemalloc.start()
    try:
        workload("heap", 1000)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    return dict(
        native_smoke=native_smoke(),
        workloads=workloads,
        heap_1000_peak_bytes=peak,
        latency=latency(),
    )
