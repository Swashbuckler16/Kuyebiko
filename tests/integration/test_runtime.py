import sys
import time

import pytest

from kuyebiko.application.benchmark import benchmark
from kuyebiko.application.runtime import Runtime
from kuyebiko.collectors.models import MonitoredRoot


def test_replay_counts_batches_including_sparse_tail():
    report = benchmark(521, 2)
    assert report["processed"] == report["accepted"] == 521
    assert report["evaluations"] == 4
    assert not report["errors"]
    assert report["failed"] == report["dropped"] == 0


@pytest.mark.skipif(sys.platform != "win32", reason="Native watcher")
def test_native_root_to_detection(tmp_path):
    runtime = Runtime()
    results = []
    runtime.engine.add_listener(results.append)
    runtime.start([MonitoredRoot(root_id="native", path=tmp_path)])
    try:
        deadline = time.monotonic() + 5
        while not results and time.monotonic() < deadline:
            (tmp_path / "example.txt").write_text("sample", encoding="utf8")
            time.sleep(0.05)
            runtime.flush()
    finally:
        runtime.stop()
    assert results
    assert len(results[-1].signal_results) == 11
    assert results[-1].metadata["mode"] == "live"
    assert results[-1].telemetry_coverage == 0.25
    assert not results[-1].evaluation_errors
    assert results[-1].total_events_evaluated > 0


def test_cli_benchmark(monkeypatch, capsys):
    import json

    from kuyebiko.main import main

    monkeypatch.setattr(sys, "argv", ["kuyebiko", "benchmark", "--events", "20"])
    main()
    data = json.loads(capsys.readouterr().out)
    assert data["processed"] == 20
    assert data["evaluations"] == 1


def test_replay_rejects_live_root(tmp_path):
    with pytest.raises(ValueError):
        Runtime(replay=True).start([MonitoredRoot(root_id="live", path=tmp_path)])
