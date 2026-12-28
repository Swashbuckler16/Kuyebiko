"""Versioned risk policy. All decisions use integer points and explicit gates."""

from collections.abc import Sequence
from typing import TYPE_CHECKING

from pydantic import BaseModel, ConfigDict, Field

from kuyebiko.detection.calibration import impact
from kuyebiko.models.incidents import IncidentConfidence as Confidence
from kuyebiko.models.incidents import IncidentSeverity as Severity

if TYPE_CHECKING:
    from kuyebiko.detection.context import DetectionContext
    from kuyebiko.detection.models import SignalResult
    from kuyebiko.detection.registry import SignalRegistry

VERSION = "12.5.0"
WEIGHTS = {
    "FS_BURST_WRITE": 20,
    "FS_RENAME_RATIO": 10,
    "FS_DELETE_RATIO": 5,
    "FS_DIRECTORY_TRAVERSAL": 15,
    "FS_EXTENSION_CONVERGENCE": 10,
    "FS_IN_PLACE_TRANSFORMATION": 10,
    "FS_LOW_AND_SLOW_ACTIVITY": 15,
    "FS_DATA_DESTRUCTION": 5,
    "FS_RECOVERY_INHIBITION": 5,
    "FS_INDICATOR_REMOVAL": 3,
    "FS_FILESYSTEM_DISCOVERY": 2,
}


class AuditModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", allow_inf_nan=False)


class Contribution(AuditModel):
    signal_id: str
    family: str
    eligible: bool
    enabled: bool
    weight: int = Field(gt=0)
    points: int = Field(ge=0)
    observed: float | None
    threshold: float | None
    excluded: str | None
    triggered: bool
    evidence_count: int
    rationale: str


class Gate(AuditModel):
    severity: Severity
    minimum: int
    minimum_coverage: float
    families: int
    failed: tuple[str, ...]


class RiskDecision(AuditModel):
    model_version: str
    score: int | None = Field(ge=0, le=100)
    severity: Severity | None
    confidence: Confidence
    confidence_score: float = Field(ge=0, le=1)
    numerator: int
    denominator: int
    policy_coverage: float = Field(ge=0, le=1)
    source_health: dict[str, str]
    telemetry_coverage: float = Field(ge=0, le=1)
    evidence_completeness: float = Field(ge=0, le=1)
    independent_families: tuple[str, ...]
    primary_indicator: bool
    witnesses: dict[str, str]
    contributions: tuple[Contribution, ...]
    gates: tuple[Gate, ...]
    limitations: tuple[str, ...]
    calibration: str | None = None

    def markdown(self, outcome: str) -> str:
        lines = [
            f"### Risk model {self.model_version}",
            self.summary(),
            f"Detector outcome {outcome}",
            f"Telemetry coverage {self.telemetry_coverage:.0%}",
            f"Policy coverage {self.policy_coverage:.0%}",
        ]
        for row in self.contributions:
            detail = row.excluded or f"{row.points}/{row.weight} points"
            lines.append(f"- {row.signal_id} {detail}")
        lines.extend(f"- {item}" for item in self.limitations)
        return "\n".join(lines)

    def summary(self) -> str:
        if self.score is None:
            return "Insufficient evidence for a risk score. " + ", ".join(
                self.limitations
            )
        reasons = next(
            (
                g.failed
                for g in reversed(self.gates)
                if self.score >= g.minimum and g.failed
            ),
            (),
        )
        return (
            f"Risk {self.score}/100 ({self.numerator}/{self.denominator} points), "
            f"{self.severity} severity, {self.confidence} confidence. "
            f"Independent families {len(self.independent_families)}."
            + (f" {self.calibration}." if self.calibration else "")
            + (
                " Higher severity blocked by " + ", ".join(reasons) + "."
                if reasons
                else ""
            )
        )


# Severity, score floor, independent families, minimum policy coverage.
BANDS = (
    (Severity.INFORMATIONAL, 0, 0, 0),
    (Severity.LOW, 20, 0, 0),
    (Severity.MEDIUM, 40, 2, 0.50),
    (Severity.HIGH, 60, 3, 0.75),
    (Severity.CRITICAL, 80, 4, 0.90),
)


def applicable(context: "DetectionContext", key: str) -> bool:
    stats = context.stats
    if key in {"FS_DELETE_RATIO", "FS_DATA_DESTRUCTION"}:
        return stats.deleted_count > 0
    if key in {"FS_RENAME_RATIO", "FS_EXTENSION_CONVERGENCE"}:
        return stats.renamed_count > 0
    if key == "FS_IN_PLACE_TRANSFORMATION":
        return stats.modified_count > 0
    if key == "FS_LOW_AND_SLOW_ACTIVITY":
        return context.window_duration_seconds >= 15 or any(
            win.window_duration_seconds >= 15
            for win in context.config.get("horizons", {}).values()
        )
    return True


def score_window(
    context: "DetectionContext | None",
    results: Sequence["SignalResult"],
    registry: "SignalRegistry",
    coverage: float,
    errors: Sequence[str] = (),
) -> RiskDecision:
    from kuyebiko.detection.advanced.contracts import (
        SourceHealth,
        TelemetryCapability,
        source_health,
    )
    from kuyebiko.detection.correlation.relationships import SignalRelationshipModel

    relationships = SignalRelationshipModel()
    health = source_health(context) if context else {}
    available = {k for k, v in health.items() if v == SourceHealth.HEALTHY}
    by_id = {r.signal_id: r for r in results}
    rows = []
    supported = {}
    potential = 0
    limitations = []
    if context is None or not context.events:
        limitations.append("empty window")
    if context and (context.is_telemetry_degraded or context.uncounted_kernel_loss):
        limitations.append(context.degradation_reason or "incomplete observation")
    if errors:
        limitations.append("evaluation error")
    for key, weight in WEIGHTS.items():
        evaluator = registry.get(key)
        enabled = bool(evaluator and evaluator.is_enabled)
        result = by_id.get(key)
        relation = relationships.get_relationship(key)
        if relation is None:
            raise ValueError(f"Missing family for policy signal {key}")
        family = relation.family.value
        triggered = bool(result and result.triggered)
        ids = {i for i in result.evidence_event_ids if i.strip()} if result else set()
        relevant = bool(context and (triggered or applicable(context, key)))
        if relevant:
            potential += weight
        reason = None
        if not evaluator:
            reason = "not registered"
        elif not enabled:
            reason = "disabled"
        elif not context or not context.events:
            reason = "empty window"
        elif not relevant:
            reason = "not applicable"
        elif TelemetryCapability.FILESYSTEM_METADATA not in available:
            reason = "filesystem unavailable"
        elif (
            key == "FS_FILESYSTEM_DISCOVERY"
            and TelemetryCapability.FILESYSTEM_READ_ACCESS not in available
        ):
            reason = "discovery unavailable"
        elif result is None:
            reason = "not evaluated"
        elif "error" in result.metadata:
            reason = "evaluation failed"
        elif result.metadata.get("missing_capabilities"):
            reason = "missing capability"
        elif result.family != relation.family:
            reason = "family mismatch"
            limitations.append("family mismatch")
        points = weight if triggered and ids and not reason else 0
        if points:
            supported.setdefault(family, set()).update(ids)
        rows.append(
            Contribution(
                signal_id=key,
                family=family,
                weight=weight,
                eligible=reason is None,
                enabled=enabled,
                observed=result.observed_metric if result else None,
                threshold=result.threshold if result else None,
                triggered=triggered,
                points=points,
                excluded=reason,
                evidence_count=len(ids),
                rationale=reason or result.explanation,
            )
        )
    fired_ids = {r.signal_id for r in rows if r.points}
    policy_coverage = (
        sum(r.weight for r in rows if not r.excluded) / potential if potential else 0
    )
    pattern = impact(context, by_id, fired_ids) if context else None
    calibration = None
    if pattern:
        bonus_key = pattern.signal
        bonus = pattern.extra_weight
        calibration = (
            f"{pattern.reason.capitalize()} across {pattern.paths} paths "
            f"in {pattern.directories} directories over {pattern.span_seconds:.1f}s "
            f"(+{bonus} weight)"
        )
    elif {"FS_DATA_DESTRUCTION", "FS_EXTENSION_CONVERGENCE"} <= fired_ids and (
        {"FS_RECOVERY_INHIBITION", "FS_INDICATOR_REMOVAL"} & fired_ids
    ):
        bonus_key = "FS_DATA_DESTRUCTION"
        bonus = 5
        calibration = "Destruction with extension changes and interference (+5 weight)"
    if calibration:
        rows = [
            r.model_copy(
                update={"weight": r.weight + bonus, "points": r.points + bonus}
            )
            if r.signal_id == bonus_key
            else r
            for r in rows
        ]
    numerator = sum(r.points for r in rows)
    denominator = sum(r.weight for r in rows if not r.excluded)
    score = (
        (200 * numerator + denominator) // (2 * denominator) if denominator else None
    )
    if not denominator:
        limitations.append("no eligible signals")
    fired = [r for r in rows if r.triggered and not r.excluded]
    completeness = (
        sum(bool(r.evidence_count) for r in fired) / len(fired) if fired else 0
    )
    if fired and completeness < 1:
        limitations.append("missing supporting evidence")
    # Specific evidence first. Broad summaries must add at least 20% new IDs.
    used = set()
    witnesses = {}
    for family, ids in sorted(
        supported.items(), key=lambda pair: (len(pair[1]), pair[0])
    ):
        novel = ids - used
        if 5 * len(novel) >= len(ids):
            witnesses[family] = min(novel)
            used.update(ids)
    count = len(witnesses)
    confidence_score = round((0, 0.4, 0.7, 0.85, 0.95)[min(count, 4)] * completeness, 3)
    if limitations:
        confidence_score = min(confidence_score, 0.35)
    confidence = (
        Confidence.INSUFFICIENT
        if not denominator or not count
        else Confidence.HIGH
        if confidence_score >= 0.8 and policy_coverage >= 0.75
        else Confidence.MODERATE
        if confidence_score >= 0.6 and policy_coverage >= 0.5
        else Confidence.LOW
    )
    gates = []
    severity = None
    primary = relationships.has_primary_attack_indicator(
        [r.signal_id for r in rows if r.points]
    )
    corroborated = bool(
        fired_ids
        & {
            "FS_RECOVERY_INHIBITION",
            "FS_INDICATOR_REMOVAL",
            "FS_DATA_DESTRUCTION",
            "FS_IN_PLACE_TRANSFORMATION",
            "FS_LOW_AND_SLOW_ACTIVITY",
        }
    )
    for level, minimum, required, minimum_coverage in BANDS:
        failed = []
        if score is None or score < minimum:
            failed.append("score threshold")
        # Impact has a dedicated High route. Do not invent independent votes
        # or let one behavioral family reach Critical.
        if pattern and level in {Severity.MEDIUM, Severity.HIGH}:
            required = 1
            minimum_coverage = max(minimum_coverage, 0.95)
        if required and not corroborated:
            failed.append("no corroborating impact")
        if count < required:
            failed.append("independent families")
        if policy_coverage < minimum_coverage:
            failed.append("policy coverage")
        if required and limitations:
            failed.append("evidence quality")
        if level in {Severity.HIGH, Severity.CRITICAL} and not primary:
            failed.append("primary indicator")
        if not failed:
            severity = level
        gates.append(
            Gate(
                severity=level,
                minimum=minimum,
                minimum_coverage=minimum_coverage,
                families=required,
                failed=tuple(failed),
            )
        )
    return RiskDecision(
        model_version=VERSION,
        calibration=calibration,
        score=score,
        severity=severity,
        confidence=confidence,
        confidence_score=confidence_score,
        numerator=numerator,
        denominator=denominator,
        source_health=health,
        telemetry_coverage=coverage,
        policy_coverage=round(policy_coverage, 4),
        evidence_completeness=round(completeness, 4),
        independent_families=tuple(witnesses),
        primary_indicator=primary,
        witnesses=witnesses,
        contributions=tuple(rows),
        gates=tuple(gates),
        limitations=tuple(limitations),
    )
