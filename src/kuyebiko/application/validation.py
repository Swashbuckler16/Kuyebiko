"""Versioned replay evaluation. No tuning or label inference from detector output."""

import hashlib
import math
import os
import platform
from collections import Counter
from dataclasses import asdict
from importlib.metadata import version

from kuyebiko.application.corpus import CASES, SEEDS, trace
from kuyebiko.application.runtime import HISTORY_LIMIT, Runtime
from kuyebiko.collectors.models import WindowsFileAction as Action
from kuyebiko.detection.risk import BANDS, WEIGHTS
from kuyebiko.detection.risk import VERSION as MODEL
from kuyebiko.integrity.ledger import encode
from kuyebiko.integrity.manifest import inventory


def ratio(n, d):
    return n / d if d else None


def wilson(n, d):
    """Descriptive 95% Wilson interval for a binomial proportion."""
    if not d:
        return None
    z = 1.95996398454
    p = n / d
    center = p + z * z / (2 * d)
    delta = z * math.sqrt((p * (1 - p) + z * z / (4 * d)) / d)
    scale = 1 + z * z / d
    return [max(0, (center - delta) / scale), min(1, (center + delta) / scale)]


def endpoint_rate(false_alerts, hours):
    if false_alerts < 0 or hours < 0:
        raise ValueError("Negative exposures are invalid")
    return ratio(24 * false_alerts, hours)


def classify(rows, levels):
    counts = Counter()
    for row in rows:
        if row["label"] not in {"benign", "positive"} or not row["scorable"]:
            counts["excluded"] += 1
            continue
        positive = row["label"] == "positive"
        alert = row["severity"] in levels
        counts[("t" if alert == positive else "f") + ("p" if alert else "n")] += 1
    tp, fp, tn, fn = [counts[k] for k in ("tp", "fp", "tn", "fn")]
    result = dict(tp=tp, fp=fp, tn=tn, fn=fn, excluded=counts["excluded"])
    for key, n, d in [
        ("precision", tp, tp + fp),
        ("recall", tp, tp + fn),
        ("fpr", fp, fp + tn),
    ]:
        result[key] = ratio(n, d)
        result[key + "_95"] = wilson(n, d)
    return result


def evaluate(case, seed, generator=trace):
    records = generator(case, seed)
    runtime = Runtime(replay=True, batch=256)
    runtime.start()
    try:
        for item in records:
            runtime.pipeline.ingestor.ingest(item)
    finally:
        stats = runtime.stop()
    root = records[0].root_id
    engine = runtime.engine
    if case.family == "gap":
        engine.set_root_telemetry_status(root, True, "synthetic_gap", True)
    config = {}
    if case.family == "missing_source":
        config = {"available_capabilities": []}
    if case.label == "fault":
        result = engine.evaluate_root(
            root, records[-1].monotonic_ns, extra_config=config
        )
    else:
        result = engine.get_latest_result(root)
    if result is None:
        raise RuntimeError("No decision for " + case.family)
    risk = result.risk
    expected = sum(r.action != Action.RENAMED_OLD_NAME for r in records)
    complete = (
        stats.ingestion.total_accepted == len(records)
        and stats.worker.events_delivered == expected
        and not result.evaluation_errors
        and not stats.worker.unexpected_errors
        and not stats.permanently_failed_events
    )
    scorable = bool(complete and risk.severity and not result.is_telemetry_degraded)
    families = risk.independent_families
    matches = {
        "below_high": risk.severity in {"informational", "low", "medium"},
        "high_or_above": risk.severity in {"high", "critical"},
        "critical": risk.severity == "critical",
        "review": None,
        "at_most_low": result.is_telemetry_degraded
        and risk.severity in {"informational", "low"},
        "insufficient": risk.score is None,
    }[case.expected_band]
    return asdict(case) | dict(
        id=f"{case.family}-{seed}",
        seed=seed,
        trace_sha256=hashlib.sha256(
            b"".join(encode(n.model_dump(mode="json")) for n in records)
        ).hexdigest(),
        raw=len(records),
        accepted=stats.ingestion.total_accepted,
        expected_events=expected,
        delivered=stats.worker.events_delivered,
        complete=complete,
        scorable=scorable,
        outcome=result.outcome.value,
        severity=risk.severity,
        score=risk.score,
        confidence=risk.confidence,
        calibration=risk.calibration,
        families=families,
        source_health=risk.source_health,
        telemetry=risk.telemetry_coverage,
        evidence=risk.evidence_completeness,
        limitations=risk.limitations,
        matches_expected=matches
        if matches is None
        else (complete and matches and len(families) >= case.min_families),
        signals=[r.signal_id for r in risk.contributions if r.points],
    )


def summarize(rows, cases=CASES, seeds=SEEDS):
    high = {"high", "critical"}
    primary = classify(rows, high)
    total = len(cases) * len(seeds)
    expected = {f"{case.family}-{s}" for case in cases for s in seeds}
    ids = {r["id"] for r in rows}
    if len(ids) != len(rows) or not ids <= expected:
        raise ValueError("Duplicate or unknown case")
    return dict(
        cases=len(rows),
        planned=total,
        traceability=len(ids) / total,
        labelled_complete=sum(
            r["scorable"] and r["label"] in {"positive", "benign"} for r in rows
        ),
        by_label={
            label: dict(
                Counter(
                    r["severity"] or "insufficient" for r in rows if r["label"] == label
                )
            )
            for label in ("benign", "positive", "ambiguous", "fault")
        },
        severity_counts=dict(Counter(r["severity"] or "insufficient" for r in rows)),
        by_workload={
            case.family: classify([r for r in rows if r["family"] == case.family], high)
            for case in cases
        },
        family_votes=dict(Counter(f for r in rows for f in r["families"])),
        high_or_critical=primary,
        medium_or_higher=classify(rows, high | {"medium"}),
        unscorable=[r["id"] for r in rows if not r["scorable"]],
        expectation_misses=[r["id"] for r in rows if r["matches_expected"] is False],
        delivery_fraction=ratio(
            sum(r["delivered"] for r in rows), sum(r["expected_events"] for r in rows)
        ),
        benign_endpoint_hours=0,
        false_high_per_endpoint_day=endpoint_rate(primary["fp"], 0),
    )


def validate(performance=False, holdout=False):
    if holdout:
        from kuyebiko.application import holdout as dataset
    else:
        from kuyebiko.application import corpus as dataset
    runtime = Runtime(replay=True)
    report = dict(
        schema=1,
        corpus=dataset.VERSION,
        seeds=dataset.SEEDS,
        model=MODEL,
        weights=WEIGHTS,
        thresholds={
            s.signal_id: s.threshold for s in runtime.engine.registry.list_evaluators()
        },
        bands=BANDS,
        source="synthetic",
        horizon_capacity=HISTORY_LIMIT,
        batch=256,
        queue_capacity=10000,
        root_limit=runtime.engine.correlator.root_limit,
        horizons=runtime.engine.correlator.horizons,
        package_sha256=hashlib.sha256(encode(inventory())).hexdigest(),
        environment=dict(
            python=platform.python_version(),
            platform=platform.platform(),
            machine=platform.machine(),
            processor=platform.processor(),
            logical_cpus=os.cpu_count(),
            dependencies={
                k: version(k) for k in ["sqlalchemy", "aiosqlite", "pydantic"]
            },
        ),
    )
    rows = [
        evaluate(case, seed, dataset.trace)
        for case in dataset.CASES
        for seed in dataset.SEEDS
    ]
    report.update(results=rows, summary=summarize(rows, dataset.CASES, dataset.SEEDS))
    if performance:
        from kuyebiko.application.profiling import profiles

        report["performance"] = profiles()
    return report
