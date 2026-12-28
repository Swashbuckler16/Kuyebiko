import pytest
from tests.unit.test_rename_provenance import _make_event

from kuyebiko.detection.engine import DetectionEngine
from kuyebiko.detection.models import DetectionOutcome
from kuyebiko.detection.multi_horizon import MultiHorizonSlidingWindow
from kuyebiko.detection.window import RootSlidingWindow
from kuyebiko.models.events import EventSource, EventType, FileEvent


def event(root="r", t=1):
    return FileEvent(
        root_id=root,
        monotonic_ns=t,
        file_path="a.txt",
        event_type="modified",
        source="windows_watcher",
    )


def test_delivery_retry_does_not_notify_twice():
    engine = DetectionEngine()
    calls = []
    engine.add_listener(calls.append)
    e = event()
    engine.process_event(e)
    engine.process_event(e)
    engine.process_event(event())
    assert len(calls) == 2
    assert calls[-1].total_events_evaluated == 2


def test_missing_context_with_known_loss():
    engine = DetectionEngine()
    engine.set_root_telemetry_status("r", True, "gap")
    assert engine.evaluate_root("r").outcome == DetectionOutcome.INSUFFICIENT_TELEMETRY


def test_empty_healthy_source_and_undeclared_records():
    engine = DetectionEngine(replay=True)
    engine.process_event(event().model_copy(update={"source": EventSource.SIMULATOR}))
    result = engine.evaluate_root(
        "r",
        1,
        extra_config={
            "available_capabilities": ["filesystem_metadata", "event_log"],
            "event_log_events": [],
        },
    )
    assert result.telemetry_coverage == 0.5
    assert (
        engine.evaluate_root(
            "r", 1, extra_config={"process_events": [{}]}
        ).telemetry_coverage
        == 0.25
    )


@pytest.mark.parametrize(
    "change",
    [
        {"root_id": "x"},
        {"event_id": "different"},
        {"monotonic_ns": 8},
        {"old_path": "other"},
        {"sequence_number": 5},
        {"file_path": "new", "new_path": "new"},
    ],
)
def test_cross_context_rename_rejected(change):
    original = _make_event(event_type=EventType.RENAMED, monotonic_ns=1)
    e = original.model_copy(update=change)
    w = RootSlidingWindow(root_id=e.root_id, window_duration_seconds=10, max_events=10)
    w.add_event(e)
    assert w.get_aggregate_stats(10).rename_pairs_count == 0


def test_eviction_needs_monitoring_proof():
    w = MultiHorizonSlidingWindow(max_active_roots=1)
    for root, t in [("r", 1), ("x", 2), ("r", 3), ("r", 400_000_000_000)]:
        w.add_event(event(root, t))
    assert w.get_context("r", 400_000_000_000).is_telemetry_degraded
    for i in range(20):
        w.get_context(str(i))
    assert w.active_root_count == 1


def test_interval_proof_and_independent_horizons():
    w = MultiHorizonSlidingWindow(max_active_roots=1)
    for root, t in [("r", 1), ("x", 2), ("r", 3)]:
        w.add_event(event(root, t))
    now = 12_000_000_000
    w.attest_observation("r", 3, now)
    ctx = w.get_context("r", now)
    assert not ctx.config["horizons"]["short"].is_telemetry_degraded
    assert ctx.config["horizons"]["long"].is_telemetry_degraded
    assert ctx.is_telemetry_degraded
    w.attest_observation("r", now, 301_000_000_000)
    assert not w.get_context("r", 301_000_000_000).is_telemetry_degraded


def test_replay_and_live_are_separate():
    from kuyebiko.models.events import EventSource

    with pytest.raises(ValueError):
        DetectionEngine().process_event(
            event().model_copy(update={"source": EventSource.SIMULATOR})
        )
    with pytest.raises(ValueError):
        DetectionEngine(replay=True).process_event(event())


def test_source_health_overrides_stale_records():
    engine = DetectionEngine(replay=True)
    engine.register_advanced_signals()
    engine.process_event(event().model_copy(update={"source": EventSource.SIMULATOR}))
    result = engine.evaluate_root(
        "r",
        1,
        extra_config={
            "available_capabilities": ["filesystem_metadata", "event_log"],
            "source_health": {"event_log": "disabled"},
            "event_log_events": [{}],
        },
    )
    assert result.telemetry_coverage == 0.25
    assert result.metadata["source_health"]["event_log"] == "disabled"
    assert not result.evaluation_errors


def test_root_churn_bounds_engine_and_windows():
    engine = DetectionEngine(correlator=MultiHorizonSlidingWindow(max_active_roots=2))
    for n in range(20):
        engine.process_event(event(str(n), n))
    assert engine.get_latest_result("0") is None
    assert engine.correlator.active_root_count == 2
    assert len(engine.correlator._continuity.gaps) <= 4


def test_nested_build_documents_are_not_discarded():
    from tests.unit.test_data_destruction import _make_context, _make_event

    from kuyebiko.detection.signals.data_destruction import (
        DataDestructionSignalEvaluator,
    )

    events = [_make_event(f"users/build/{i % 4}/contract{i}.docx") for i in range(25)]
    assert DataDestructionSignalEvaluator().evaluate(_make_context(events)).triggered


def test_name_only_indexer_is_not_suppressed():
    from tests.unit.test_filesystem_discovery import _make_context

    from kuyebiko.detection.advanced.contracts import DiscoveryTelemetryEvent
    from kuyebiko.detection.signals.filesystem_discovery import (
        FilesystemDiscoverySignalEvaluator,
    )

    records = [
        DiscoveryTelemetryEvent(
            root_id="root-1",
            process_name="SearchIndexer.exe",
            target_directory=str(n),
            monotonic_ns=10,
        )
        for n in range(20)
    ]
    ctx = _make_context(
        discovery_events=records,
        available_capabilities={"filesystem_metadata", "filesystem_read_access"},
        window_duration_seconds=2,
        evaluated_monotonic_ns=10,
    )
    assert (
        FilesystemDiscoverySignalEvaluator(min_directories=15, threshold=5)
        .evaluate(ctx)
        .triggered
    )


@pytest.mark.parametrize(
    "provider,channel,expected",
    [
        ("Microsoft-Windows-Eventlog", "Security", True),
        ("other", "Security", False),
        ("Microsoft-Windows-Eventlog", "Application", False),
    ],
)
def test_log_identity_and_duplicate_records(provider, channel, expected):
    from tests.unit.test_indicator_removal import _make_context, _make_event

    from kuyebiko.detection.advanced.contracts import EventLogTelemetryEvent
    from kuyebiko.detection.signals.indicator_removal import (
        IndicatorRemovalSignalEvaluator,
    )

    log = EventLogTelemetryEvent(
        root_id="root-1",
        provider_name=provider,
        channel=channel,
        event_code=1102,
        monotonic_ns=10,
    )
    ctx = _make_context(
        [_make_event("exports/notes.evtx")],
        event_log_events=[{}, log, log],
        available_capabilities={"filesystem_metadata", "event_log"},
        evaluated_monotonic_ns=10,
    )
    result = IndicatorRemovalSignalEvaluator().evaluate(ctx)
    assert result.triggered == expected
    assert len(result.evidence_event_ids) == int(expected)
    assert result.metadata["rejected_auxiliary_events_count"] >= 2


def test_live_rejects_simulated_telemetry():
    with pytest.raises(ValueError, match="replay"):
        DetectionEngine().evaluate_root("r", extra_config={"event_log_events": []})


def test_weak_recovery_volume_cannot_establish_intent():
    from tests.unit.test_recovery_inhibition import _make_context, _make_event

    from kuyebiko.detection.signals.recovery_inhibition import (
        RecoveryInhibitionSignalEvaluator,
    )

    ctx = _make_context([_make_event(f"vms/instance{i}.vhdx") for i in range(10)])
    assert not RecoveryInhibitionSignalEvaluator().evaluate(ctx).triggered


def test_unrelated_process_text_is_not_recovery_evidence():
    import time

    from tests.unit.test_recovery_inhibition import _make_context

    from kuyebiko.detection.advanced.contracts import ProcessTelemetryEvent
    from kuyebiko.detection.signals.recovery_inhibition import (
        RecoveryInhibitionSignalEvaluator,
    )

    record = ProcessTelemetryEvent(
        process_id=1,
        process_name="editor.exe",
        root_id="root-1",
        command_line="vssadmin delete shadows",
        monotonic_ns=time.monotonic_ns(),
    )
    ctx = _make_context(
        [],
        process_events=[record],
        available_capabilities={"filesystem_metadata", "process_execution"},
    )
    assert not RecoveryInhibitionSignalEvaluator().evaluate(ctx).triggered
