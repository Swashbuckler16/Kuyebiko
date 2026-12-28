"""Regression tests for the frozen synthetic corpus and timing boundaries."""

import json
import sys
from pathlib import Path

import pytest

from kuyebiko.application.corpus import CASES, SEEDS, trace
from kuyebiko.application.profiling import latency, native_smoke, percentiles, workload
from kuyebiko.application.validation import classify, endpoint_rate, summarize, wilson
from kuyebiko.main import main


def test_exact_denominators_and_exclusions():
    rows = [
        dict(label=label, severity=severity, scorable=ok)
        for label, severity, ok in [
            ("positive", "high", True),
            ("positive", "low", True),
            ("benign", "critical", True),
            ("benign", "low", True),
            ("benign", "low", True),
            ("ambiguous", "critical", True),
            ("fault", "high", False),
            ("positive", None, False),
        ]
    ]
    result = classify(rows, {"high", "critical"})
    assert [result[k] for k in ("tp", "fp", "tn", "fn", "excluded")] == [1, 1, 2, 1, 3]
    assert result["precision"] == result["recall"] == 0.5
    assert result["fpr"] == pytest.approx(1 / 3)
    assert wilson(5, 10) == pytest.approx([0.23659, 0.76341], abs=0.00001)
    assert classify([], {"high"})["precision"] is None
    assert endpoint_rate(2, 48) == 1 and endpoint_rate(0, 0) is None
    with pytest.raises(ValueError):
        endpoint_rate(0, -1)


def test_frozen_groups_and_bounds():
    assert len(CASES) == len({c.family for c in CASES}) == 15
    assert len(set(SEEDS)) == 5 and not set(SEEDS) & {17, 7027}
    for case in CASES:
        for seed in SEEDS:
            data = trace(case, seed)
            assert data == trace(case, seed) and 0 < len(data) < 256
            assert all(n.root_id == "holdout" for n in data)
            assert all(
                a.monotonic_ns < b.monotonic_ns
                for a, b in zip(data[:-1], data[1:], strict=True)
            )


@pytest.mark.parametrize("fresh", [False, True])
def test_validation_matches_published_holdout(monkeypatch, capsys, fresh):
    docs = Path(__file__).resolve().parents[2] / "docs"
    filename = "phase-12-5-1-holdout.json" if fresh else "phase-12-5-1-results.json"
    monkeypatch.setattr(
        sys, "argv", ["kuyebiko", "validate"] + (["--holdout"] if fresh else [])
    )
    main()
    report = json.loads(capsys.readouterr().out)
    published = json.loads((docs / filename).read_text(encoding="utf-8-sig"))
    for key in (
        "summary",
        "results",
        "corpus",
        "seeds",
        "model",
        "thresholds",
        "bands",
        "weights",
    ):
        assert report[key] == published[key]
    assert "performance" not in report
    summary = report["summary"]
    assert summary["traceability"] == summary["delivery_fraction"] == 1
    assert summary["cases"] == (70 if fresh else 75)
    assert summary["labelled_complete"] == (55 if fresh else 60)
    assert summary["high_or_critical"]["fp"] == 0
    assert summary["high_or_critical"]["fn"] == 10
    assert summary["medium_or_higher"]["fn"] == 0
    for row in report["results"]:
        if row["severity"] in {"high", "critical"}:
            assert len(row["families"]) >= 3
        if row["family"] == "bulk_document_edit":
            assert row["severity"] == "medium"
    assert summary["medium_or_higher"]["fp"] <= (6 if fresh else 0)
    if fresh:
        assert not set(report["seeds"]) & set(SEEDS)
    else:
        baseline = json.loads(
            (docs / "phase-12-results.json").read_text(encoding="utf-8-sig")
        )
        assert summarize(baseline["results"]) == baseline["summary"]
        for current, old in zip(report["results"], baseline["results"], strict=True):
            for key in ("id", "trace_sha256", "label", "min_families", "expected_band"):
                assert current[key] == old[key]
        assert len(summary["expectation_misses"]) == 10
    assert summary["false_high_per_endpoint_day"] is None
    assert len(summary["unscorable"]) == 10
    assert len({r["trace_sha256"] for r in report["results"]}) == summary["cases"]
    assert all(
        r["matches_expected"] for r in report["results"] if r["label"] == "fault"
    )
    with pytest.raises(ValueError):
        summarize(report["results"] * 2)


def test_nearest_rank():
    assert percentiles([3, 1, 2]) == dict(n=3, p50=2, p95=3, p99=3)
    assert percentiles([])["p95"] is None
    assert percentiles(range(1, 101))["p99"] == 99


def test_saturation_preserves_loss_after_recovery():
    result = workload("saturation", 34)
    assert result["queue_recovered"] and result["dropped"] == 1
    assert result["submitted"] == 35
    assert result["accepted"] == result["processed"] == 34
    assert result["peak_queue"] == 32 and result["degraded_evaluations"] == 1


def test_pipeline_samples_and_temporary_commit(tmp_path, monkeypatch):
    monkeypatch.setenv("KUYEBIKO_DATABASE_PATH", str(tmp_path / "live.db"))
    result = workload("multi_root", 520, roots=2)
    assert result["pipeline_ms"]["n"] == 520
    assert result["evaluation_ms"]["n"] == 4
    timing = latency(samples=2)
    assert timing["commit_ms"]["n"] == timing["notification_ms"]["n"] == 2
    assert timing["commit_ms"]["p50"] > 0
    assert not (tmp_path / "live.db").exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native watcher")
def test_native_smoke():
    result = native_smoke()
    assert result["processed"] > 0 and result["decisions"]
    assert result["distinct_paths"] == result["created"] == 12
    assert not result["kernel_overflows"] and not result["dropped"]
