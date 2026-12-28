"""Boundary and evidence checks for the contextual severity gates."""

import pytest
from tests.fixtures import fixture_event

from kuyebiko.application.runtime import Runtime
from kuyebiko.detection.risk import RiskDecision, score_window


def replay(
    loss=False,
    *,
    count=46,
    directories=6,
    suffix="docx",
    repeat=False,
    gap=False,
    disabled=None,
    pause=False,
    writes=6,
):
    engine = Runtime(replay=True).engine
    if disabled:
        engine.registry.set_enabled(disabled, False)
    for i in range(count + (writes if loss else 0)):
        index = i % 6 if repeat else i
        path = f"dept{index % directories}/record{index}.{suffix}"
        if loss and i >= count:
            path = f"work/item{i}.txt"
        t = i * 10_000_000 if loss else (i * 1_000_000_000)
        if pause:
            t = (i // 24) * 40_000_000_000 + i * 1_000_000
        engine.process_event(
            fixture_event(
                root_id="r",
                file_path=path,
                event_type="deleted" if loss and i < count else "modified",
                event_id=str(i),
                monotonic_ns=t,
                source="simulator",
            )
        )
    if gap:
        engine.set_root_telemetry_status("r", True, "test_gap", True)
    return engine, t


@pytest.mark.parametrize("loss", [False, True])
def test_impact_is_auditable_and_does_not_raise_confidence(loss):
    engine, t = replay(loss)
    risk = engine.evaluate_root("r", t).risk
    assert risk.severity == "medium" and risk.confidence in {"low", "moderate"}
    assert len(risk.independent_families) < 3
    high = next(g for g in risk.gates if g.severity == "high")
    assert high.families == 3 and "independent families" in high.failed
    assert "independent families" in risk.summary()
    assert "46 paths" in risk.calibration and risk.calibration in risk.markdown(
        "review"
    )
    assert risk.numerator == sum(r.points for r in risk.contributions)
    assert risk.denominator == sum(
        r.weight for r in risk.contributions if not r.excluded
    )
    old = risk.model_dump(exclude={"calibration"})
    old["model_version"] = "7.0.0"
    assert RiskDecision.model_validate(old).calibration is None
    ctx = engine.correlator.get_context(root_id="r", now_monotonic_ns=t)
    results, errors = engine.registry.evaluate_all(ctx)
    assert not errors
    unsupported = [
        r.model_copy(update={"evidence_event_ids": ["unknown"]}) for r in results
    ]
    assert score_window(ctx, unsupported, engine.registry, 0.25).calibration is None
    for kwargs in [{"gap": True}, {"disabled": "FS_BURST_WRITE"}]:
        engine, t = replay(loss, **kwargs)
        limited = engine.evaluate_root("r", t).risk
        assert limited.severity in {"low", "informational"}


@pytest.mark.parametrize(
    "options",
    [
        dict(loss=True, count=44),
        dict(loss=True, writes=4),
        dict(loss=True, suffix="tmp"),
        dict(loss=True, repeat=True),
        dict(loss=True, directories=4),
        dict(repeat=True),
        dict(suffix="idx"),
        dict(directories=4),
        dict(pause=True),
        dict(disabled="FS_LOW_AND_SLOW_ACTIVITY"),
    ],
)
def test_impact_requires_distinct_supported_document_activity(options):
    engine, t = replay(**options)
    risk = engine.evaluate_root("r", t).risk
    assert risk.calibration is None
    assert risk.severity not in {"high", "critical"}


@pytest.mark.parametrize("suffix", ["docx", "VSS", "tmp"])
@pytest.mark.parametrize("loss", [True, False])
def test_indexed_and_scanned_evaluation_match(suffix, loss):
    engine, t = replay(loss, suffix=suffix)
    ctx = engine.correlator.get_context(root_id="r", now_monotonic_ns=t)
    assert ctx._indexed
    plain = ctx.model_copy(deep=True)
    plain._indexed = False
    for snapshot in plain.config["horizons"].values():
        snapshot._indexed = False

    def signals(c):
        results, errors = engine.registry.evaluate_all(c)
        assert not errors
        return [r.model_dump(exclude={"evaluated_at_utc"}) for r in results]

    assert signals(ctx) == signals(plain)


def test_paced_samples_and_delivery():
    from kuyebiko.application.profiling import workload

    sample = workload("paced", 300, rate=200)
    assert sample["processed"] == sample["accepted"] == 300
    assert len(sample["queue_depth_each_second"]) == 1
    assert sample["failed"] == sample["dropped"] == sample["evaluation_errors"] == 0
