"""Frozen synthetic calibration and evaluation cases for policy 12.5.1."""

from datetime import UTC, datetime, timedelta
from random import Random

import pytest
from tests.fixtures import fixture_event
from tests.integration.test_phase5_synthetic_corpus import run_corpus

from kuyebiko.application.runtime import Runtime
from kuyebiko.detection.models import DetectionOutcome, DetectionResult
from kuyebiko.detection.risk import RiskDecision, score_window
from kuyebiko.detection.suppression import Suppression, review_notification

END = 30_000_000_000


def scenario(seed, extended=False, benign=False):
    rng = Random(seed)
    engine = Runtime(replay=True).engine

    def add(i, t, action, path, **kw):
        engine.process_event(
            fixture_event(
                root_id="r",
                file_path=path,
                event_type=action,
                event_id=str(i),
                monotonic_ns=t,
                source="simulator",
                **kw,
            )
        )

    dirs = rng.randint(5, 10)
    if extended:
        for i in range(20):
            add(i, i * 1_000_000_000, "modified", f"d{i % dirs}/a{i}.doc")
    for i in range(20):
        add(i + 20, END, "modified", f"d{i % dirs}/b{i}.doc")
    if not benign:
        for i in range(40):
            path = f"d{i % dirs}/r{i}.changed"
            add(
                i + 40,
                END,
                "renamed",
                path,
                old_path=f"d{i % dirs}/r{i}.{i % 4}",
                new_path=path,
                correlation_provenance="simulator:fixture",
            )
        add(80, END, "deleted", "WindowsImageBackup/a.wbcat")
        add(81, END, "deleted", "kuyebiko.db")
    return engine


@pytest.mark.parametrize("extended,expected", [(False, "high"), (True, "critical")])
def test_default_reachability_and_replay(extended, expected):
    engine = scenario(17, extended)
    result = engine.evaluate_root("r", END)
    decision = result.risk
    assert decision.severity == expected
    assert decision.telemetry_coverage == 0.25
    assert decision.confidence == "high"
    assert len(set(decision.witnesses.values())) == len(decision.independent_families)
    assert decision == scenario(17, extended).evaluate_root("r", END).risk
    assert (
        DetectionResult.model_validate_json(result.model_dump_json()).risk == decision
    )
    assert RiskDecision.model_validate_json(decision.model_dump_json()) == decision
    assert decision.model_version == "12.5.1"
    candidate = result.incident_candidate()
    assert candidate.evaluation_id == result.evaluation_id
    assert candidate.model_version == decision.model_version
    assert candidate.risk_score == decision.score == (80 if extended else 64)
    assert candidate.confidence == "high" and candidate.severity == expected
    assert set(decision.witnesses.values()) <= set(candidate.evidence_event_ids)
    assert decision.summary() == result.explanation
    engine.set_root_telemetry_status("r", True, "overflow", True)
    degraded = engine.evaluate_root("r", END).risk
    assert degraded.severity == "low"
    assert degraded.confidence == "low"
    assert "evidence quality" in degraded.gates[-1].failed


def test_disabled_unavailable_and_zero_denominator():
    engine = scenario(17)
    baseline = engine.evaluate_root("r", END).risk
    engine.registry.set_enabled("FS_BURST_WRITE", False)
    decision = engine.evaluate_root("r", END).risk
    rows = {r.signal_id: r for r in decision.contributions}
    assert rows["FS_BURST_WRITE"].excluded == "disabled"
    assert rows["FS_FILESYSTEM_DISCOVERY"].excluded == "discovery unavailable"
    assert baseline.denominator - decision.denominator == 20
    assert baseline.numerator - decision.numerator == 20
    for key in engine.registry.list_signal_ids():
        engine.registry.set_enabled(key, False)
    empty = engine.evaluate_root("r", END)
    assert empty.outcome == DetectionOutcome.INSUFFICIENT_TELEMETRY
    assert empty.risk.score is empty.risk.severity is None
    assert empty.incident_candidate() is None
    assert empty.risk.confidence == "insufficient"


def test_isolation_and_partial_evaluation():
    engine = scenario(17)
    result = engine.evaluate_root("r", END, target_signals=["FS_BURST_WRITE"])
    assert result.risk.score == 100
    assert result.risk.severity == "low"
    assert "policy coverage" in result.risk.gates[-1].failed
    assert engine.evaluate_root("missing", END).risk.score is None
    unavailable = engine.evaluate_root(
        "r", END, extra_config={"source_health": {"filesystem_metadata": "unavailable"}}
    )
    assert unavailable.risk.score is None


def test_development_corpus_bounds():
    benign, suspicious = run_corpus()
    assert all(r.risk.severity in {"low", "informational"} for r in benign)
    for result in benign + suspicious:
        risk = result.risk
        assert 0 <= risk.score <= 100
        assert all(0 <= row.points <= row.weight for row in risk.contributions)
        assert risk.denominator == sum(
            r.weight for r in risk.contributions if not r.excluded
        )
        assert risk.numerator == sum(r.points for r in risk.contributions)
        assert risk.score == int(100 * risk.numerator / risk.denominator + 0.5)


def test_notification_audit_fails_closed():
    now = datetime.now(UTC)
    rule = Suppression(
        rule_id="test",
        approved_by="owner",
        reason="verified backup",
        root_id="r",
        relative_file="folder/a.txt",
        image_sha256="a" * 64,
        approved_at=now,
        reviewed_at=now,
        expires_at=now + timedelta(hours=1),
    )
    data = dict(
        evaluation_id="e",
        root_id="r",
        relative_file=rule.relative_file,
        now=now,
        confirmed=True,
        verified_image_sha256="a" * 64,
    )
    audit = review_notification(rule, **data)
    assert audit.decision == "suppress" and audit.rule.approved_by == "owner"
    for override in (
        dict(confirmed=False),
        dict(verified_image_sha256="b" * 64),
        dict(verified_image_sha256=None),
        dict(root_id="other"),
        dict(now=rule.expires_at),
        dict(relative_file="folder/b.txt"),
    ):
        assert review_notification(rule, **(data | override)).decision == "deliver"
    revoked = rule.model_copy(update={"revoked_at": now})
    assert review_notification(revoked, **data).decision == "deliver"
    with pytest.raises(ValueError):
        Suppression.model_validate(
            rule.model_dump() | {"expires_at": now + timedelta(days=31)}
        )
    for path in ("*", "../anything", "C:/temp", "folder/"):
        with pytest.raises(ValueError):
            Suppression.model_validate(rule.model_dump() | {"relative_file": path})


def test_overlapping_evidence_errors_and_missing_support():
    engine = scenario(17, True)
    ctx = engine.correlator.get_context(root_id="r", now_monotonic_ns=END)
    results, errors = engine.registry.evaluate_all(ctx)
    assert not errors

    def evaluate(ids):
        return score_window(
            ctx,
            [
                s.model_copy(
                    update={"evidence_event_ids": ids + [str(i)] if ids else []}
                )
                for i, s in enumerate(results)
            ],
            engine.registry,
            0.25,
        )

    overlap = evaluate([str(i) for i in range(20, 40)])
    assert overlap.score == 80 and len(overlap.independent_families) == 1
    assert overlap.severity == "low"
    missing = evaluate([])
    assert missing.score == 0 and missing.evidence_completeness == 0
    assert missing.confidence == "insufficient"
    assert "missing supporting evidence" in missing.limitations
    failed = score_window(ctx, results, engine.registry, 0.25, ["failure"])
    assert failed.severity == "low" and failed.confidence == "low"
    assert failed == score_window(
        ctx, results[::-1], engine.registry, 0.25, ["failure"]
    )
