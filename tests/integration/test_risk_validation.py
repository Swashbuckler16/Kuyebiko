"""Held-out replay suite for risk 12.5.0. Freeze seed and labels across comparisons."""

from random import Random

from tests.fixtures import fixture_event

from kuyebiko.application.runtime import Runtime

SEED = 7027
END = 60_000_000_000


def validation_cases():
    rng = Random(SEED)
    for workload, actions in {
        "import": ["created"] * 55,
        "edits": ["modified"] * 6,
        "cleanup": ["deleted"] * 12,
        "purge": ["deleted"] * 45,
        "rewrite": ["modified"] * 28,
        "unverified": ["modified"] * 24 + ["renamed"] * 51 + ["deleted"],
        "mixed": ["modified"] * 24 + ["renamed"] * 51 + ["deleted"],
    }.items():
        engine = Runtime(replay=True).engine
        for i, action in enumerate(actions):
            base = f"team{rng.randrange(8)}/report{i}"
            path = base + rng.choice([".doc", ".pdf", ".xlsx"])
            extra = {}
            if action == "renamed":
                extra = dict(
                    old_path=path,
                    new_path=base + ".changed",
                    correlation_provenance="simulator:fixture"
                    if workload == "mixed"
                    else "simulator:validation",
                )
                path = extra["new_path"]
            elif workload in {"mixed", "unverified"} and action == "deleted":
                path = "WindowsImageBackup/archive.wbcat"
            engine.process_event(
                fixture_event(
                    root_id="validation",
                    event_id=f"v{i}",
                    monotonic_ns=END - (len(actions) - i) * 12_000_000,
                    event_type=action,
                    source="simulator",
                    file_path=path,
                    **extra,
                )
            )
        risk = engine.evaluate_root("validation", END).risk
        yield workload, workload in {"purge", "rewrite", "mixed", "unverified"}, risk


def test_validation_at_high_threshold():
    counts = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
    observed = {}
    for workload, positive, risk in validation_cases():
        observed[workload] = (risk.score, risk.severity)
        assert risk.model_version == "12.5.0" and risk.score is not None
        alert = risk.severity in {"high", "critical"}
        counts[("T" if alert == positive else "F") + ("P" if alert else "N")] += 1
    assert observed == {
        "import": (60, "low"),
        "edits": (0, "informational"),
        "cleanup": (29, "low"),
        "purge": (37, "low"),
        "rewrite": (66, "low"),
        "unverified": (41, "medium"),
        "mixed": (61, "high"),
    }
    assert counts == {"TP": 1, "FP": 0, "TN": 3, "FN": 3}
