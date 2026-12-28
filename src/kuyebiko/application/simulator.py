"""Closed, deterministic metadata scenarios. No filesystem targets or live sinks."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from random import Random
from threading import Event
from types import MappingProxyType
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from kuyebiko.application.runtime import Runtime
from kuyebiko.collectors.models import RawFileNotification
from kuyebiko.collectors.models import WindowsFileAction as Action

ROOT = "synthetic-11"
EPOCH = datetime(2025, 1, 1, tzinfo=UTC)
LIMIT = 160


@dataclass(frozen=True)
class Scenario:
    title: str
    label: str
    expected: str
    description: str


SCENARIOS = MappingProxyType(
    {
        "edits": Scenario(
            "Everyday edits",
            "benign",
            "informational",
            "Six ordinary document updates in one folder.",
        ),
        "import": Scenario(
            "Bulk import",
            "benign",
            "low",
            "A burst of new documents across folders with overlapping evidence.",
        ),
        "mixed": Scenario(
            "Coordinated changes",
            "suspicious",
            "high",
            "A short burst of edits, paired renames and two removal indicators.",
        ),
        "sustained": Scenario(
            "Sustained activity",
            "suspicious",
            "critical",
            "Earlier edits add long-window evidence to coordinated changes.",
        ),
        "gap": Scenario(
            "Collection gap",
            "fault",
            "low",
            "The sustained scenario with a simulated observation gap at evaluation.",
        ),
    }
)


class Simulation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    scenario: Literal["edits", "import", "mixed", "sustained", "gap"]
    seed: int = Field(default=17, ge=0, le=2147483647)


@dataclass(frozen=True)
class Fixture:
    spec: Simulation
    notifications: tuple[RawFileNotification, ...]
    source: Literal["simulator"] = "simulator"
    version: int = 1


def fixture(spec: Simulation) -> Fixture:
    rng = Random(spec.seed)
    dirs = rng.randint(5, 10)
    items = []

    def add(action, path, ms):
        items.append(
            RawFileNotification(
                root_id=ROOT,
                relative_path=path,
                action=action,
                observed_at=EPOCH + timedelta(milliseconds=ms),
                monotonic_ns=ms * 1_000_000,
                is_directory=False,
            )
        )

    if spec.scenario == "edits":
        for i in range(6):
            add(Action.MODIFIED, f"notes/entry{i}.txt", 1000 + i * 1200)
    elif spec.scenario == "import":
        for i in range(55):
            add(Action.ADDED, f"team{i % dirs}/report{i}.pdf", 1000 + i * 25)
    else:
        if spec.scenario in ("sustained", "gap"):
            for i in range(20):
                add(Action.MODIFIED, f"d{i % dirs}/a{i}.doc", 1000 + i * 1000)
        for i in range(20):
            add(Action.MODIFIED, f"d{i % dirs}/b{i}.doc", 30000 + i * 10)
        for i in range(40):
            base = f"d{i % dirs}/r{i}"
            add(Action.RENAMED_OLD_NAME, f"{base}.{i % 4}", 30200 + i * 20)
            add(Action.RENAMED_NEW_NAME, base + ".changed", 30210 + i * 20)
        add(Action.REMOVED, "WindowsImageBackup/a.wbcat", 31000)
        add(Action.REMOVED, "kuyebiko.db", 31010)
    return Fixture(spec, tuple(items))


def simulate(
    spec: Simulation, cancel: Event | None = None, *, paced: bool = False
) -> dict:
    """Replay one internally generated fixture with a private queue and clock."""
    stop = cancel or Event()
    case = SCENARIOS[spec.scenario]
    data = fixture(spec)
    records = data.notifications
    if not 1 <= len(records) <= LIMIT:
        raise ValueError("Invalid scenario size")
    report = dict(
        source=data.source,
        fixture_version=data.version,
        root=ROOT,
        scenario=spec.scenario,
        seed=spec.seed,
        label=case.label,
        expected_severity=case.expected,
        notifications=len(records),
        directories=len(
            {
                item.relative_path.partition("/")[0]
                if "/" in item.relative_path
                else ""
                for item in records
            }
        ),
        virtual_start=records[0].observed_at.isoformat(),
        virtual_end=records[-1].observed_at.isoformat(),
        limitation="Synthetic metadata only. No live monitoring or incident writes.",
    )
    runtime = Runtime(replay=True, batch=LIMIT + 1, capacity=LIMIT)
    submitted = 0
    runtime.start()
    try:
        for item in records:
            if stop.is_set() or (paced and stop.wait(0.025)):
                break
            if runtime.pipeline.ingestor.ingest(item) != "accepted":
                raise RuntimeError("Synthetic queue rejected a record")
            submitted += 1
    except KeyboardInterrupt:
        stop.set()
    finally:
        stats = runtime.stop()
    report.update(submitted=submitted, processed=stats.worker.events_delivered)
    if stop.is_set() or submitted != len(records):
        return report | dict(status="cancelled")
    result = runtime.engine.get_latest_result(ROOT)
    if spec.scenario == "gap":
        runtime.engine.set_root_telemetry_status(ROOT, True, "simulated_gap", True)
        result = runtime.engine.evaluate_root(ROOT, records[-1].monotonic_ns)
    if (
        not result
        or result.evaluation_errors
        or stats.permanently_failed_events
        or stats.worker.normalization_failures
        or stats.known_application_dropped
        or stats.worker.events_delivered
        != sum(item.action != Action.RENAMED_OLD_NAME for item in records)
    ):
        raise RuntimeError("Incomplete replay. No classification available.")
    if stop.is_set():
        return report | dict(status="cancelled")
    risk = result.risk
    return report | dict(
        status="completed",
        model_version=risk.model_version,
        outcome=result.outcome.value,
        severity=risk.severity,
        score=risk.score,
        confidence=risk.confidence,
        coverage=risk.telemetry_coverage,
        completeness=risk.evidence_completeness,
        degraded=result.is_telemetry_degraded,
        limitations=list(risk.limitations),
        summary=risk.summary(),
        matches_expected=risk.severity == case.expected,
        signals=[
            dict(
                signal=row.signal_id,
                points=row.points,
                weight=row.weight,
                observed=row.observed,
                threshold=row.threshold,
                excluded=row.excluded,
            )
            for row in risk.contributions
        ],
    )
