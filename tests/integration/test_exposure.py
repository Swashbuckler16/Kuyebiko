"""Coverage limits, alert episode counting and a private live folder test."""

import json
import sys
from datetime import UTC, datetime
from threading import Timer
from types import SimpleNamespace

import pytest
from tests.fixtures import fixture_event

from kuyebiko.application.exposure import Exposure, observe_folder, reviewed_rate
from kuyebiko.application.runtime import HISTORY_LIMIT, Runtime
from kuyebiko.main import main


def test_review_requires_healthy_measured_exposure():
    sample = Exposure()
    assert sample.report(86400)["valid_hours"] == 0
    for severity in ("low", "high", "critical", "medium", "high"):
        result = SimpleNamespace(
            is_telemetry_degraded=False,
            evaluation_errors=[],
            evaluated_at_utc=datetime.now(UTC),
            risk=SimpleNamespace(severity=severity, limitations=[]),
        )
        sample.observe(result)
    assert sample.report(86399)["high_episodes_per_day"] is None
    with pytest.raises(ValueError):
        reviewed_rate(sample.report(86399), 1)
    report = sample.report(172800)
    assert report["high_episodes"] == len(report["episode_starts_utc"]) == 2
    assert report["high_episodes_per_day"] == 1
    assert reviewed_rate(report, 1) == 0.5
    for count in [-1, 3, True]:
        with pytest.raises(ValueError):
            reviewed_rate(report, count)
    result.is_telemetry_degraded = True
    sample.observe(result)
    assert sample.report(172800)["valid_hours"] == 0
    with pytest.raises(ValueError):
        reviewed_rate(sample.report(172800), 0)


def test_invalid_duration_and_loss(tmp_path):
    for duration in [0, 604801]:
        with pytest.raises(ValueError):
            observe_folder(tmp_path, duration)
    sample = Exposure()
    sample.check(SimpleNamespace(active_watchers=0, known_application_dropped=1))
    assert sample.invalid == {"collection_loss", "watcher_unhealthy"}


@pytest.mark.skipif(sys.platform != "win32", reason="Windows watcher")
def test_live_observe_only_reports_aggregates(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(
        sys, "argv", ["kuyebiko", "observe", str(tmp_path), "--seconds", "3"]
    )
    note = tmp_path / "private-name.txt"
    writer = Timer(1, lambda: note.write_text("fixture", encoding="utf8"))
    writer.start()
    try:
        main()
    finally:
        writer.join()
    output = capsys.readouterr().out
    assert note.name not in output and str(tmp_path) not in output
    report = json.loads(output)
    assert report["events"] >= 1 and report["valid_hours"] > 0
    assert report["high_episodes_per_day"] is None


@pytest.mark.parametrize("limit,expected", [(HISTORY_LIMIT, False), (10000, True)])
def test_history_capacity_retains_loss_signal(limit, expected):
    engine = Runtime(replay=True, batch=50000, history_limit=limit).engine
    count = 30000 if not expected else 10001
    for i in range(count):
        engine.process_event(
            fixture_event(
                root_id="r",
                event_id=str(i),
                file_path=f"dept{i % 6}/note{i}.txt",
                event_type="modified",
                monotonic_ns=i * 500000,
                source="simulator",
            )
        )
    result = engine.evaluate_root("r", (count - 1) * 500000)
    assert result.is_telemetry_degraded is expected
    assert not result.evaluation_errors
    if expected:
        assert result.risk.severity in {"low", "informational"}
