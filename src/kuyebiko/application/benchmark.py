"""Measure queue-to-result processing with synthetic metadata, no file operations."""

import ctypes
import math
import platform
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor

from kuyebiko.application.runtime import Runtime
from kuyebiko.collectors.models import RawFileNotification, WindowsFileAction


def peak_working_set():
    if platform.system() != "Windows":
        return None
    from ctypes import wintypes

    class Counters(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("faults", wintypes.DWORD),
            ("peak", ctypes.c_size_t),
            ("other", ctypes.c_size_t * 7),
        ]

    info = Counters()
    info.cb = ctypes.sizeof(info)
    if ctypes.windll.psapi.GetProcessMemoryInfo(
        ctypes.c_void_p(-1), ctypes.byref(info), info.cb
    ):
        return info.peak
    return None


def benchmark(count=10000, roots=1, *, batch=256):
    if not 1 <= roots <= min(100, count) or count > 1000000:
        raise ValueError("Expected 1..100 roots and roots <= events <= 1000000")
    runtime = Runtime(replay=True, batch=batch)
    starts = {}
    delays = []
    errors = []
    degraded = 0

    def record(result):
        nonlocal degraded
        degraded += int(result.is_telemetry_degraded)
        errors.extend(result.evaluation_errors)
        if starts[result.root_id]:
            delays.append(
                (time.monotonic_ns() - starts[result.root_id].popleft()) / 1e6
            )

    runtime.engine.add_listener(record)

    def submit(index):
        root = f"r{index}"
        starts[root] = deque()
        accepted = 0
        for n in range(index, count, roots):
            now = time.monotonic_ns()
            if accepted % batch == 0:
                starts[root].append(now)
            item = RawFileNotification(
                root_id=root,
                relative_path=f"dir{n % 17}/file{n}.txt",
                action=WindowsFileAction.MODIFIED,
                monotonic_ns=now,
            )
            if runtime.pipeline.ingestor.ingest(item) == "accepted":
                accepted += 1
            elif accepted % batch == 0:
                starts[root].pop()

    runtime.start()
    cpu = time.process_time()
    start = time.perf_counter()
    try:
        with ThreadPoolExecutor(max_workers=roots) as pool:
            list(pool.map(submit, range(roots)))
    finally:
        stats = runtime.stop()
    elapsed = time.perf_counter() - start
    delays.sort()
    return dict(
        python=platform.python_version(),
        platform=platform.platform(),
        workload="synthetic modifications",
        roots=roots,
        batch=batch,
        submitted=count,
        accepted=stats.ingestion.total_accepted,
        processed=stats.total_processed,
        dropped=stats.known_application_dropped,
        failed=stats.permanently_failed_events,
        peak_queue=stats.peak_queue_depth,
        evaluations=len(delays),
        degraded_evaluations=degraded,
        errors=errors,
        seconds=round(elapsed, 3),
        processed_per_second=round(stats.total_processed / elapsed, 1),
        p95_batch_ms=round(delays[math.ceil(len(delays) * 0.95) - 1], 2)
        if delays
        else None,
        cpu_seconds=round(time.process_time() - cpu, 3),
        peak_working_set_bytes=peak_working_set(),
    )
