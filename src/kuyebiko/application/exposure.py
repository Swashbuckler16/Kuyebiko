"""Measure a supervised benign workload on one explicitly selected Windows root."""

import time
from datetime import UTC, datetime

from kuyebiko.application.runtime import Runtime
from kuyebiko.application.validation import endpoint_rate
from kuyebiko.collectors.models import MonitoredRoot
from kuyebiko.detection.risk import VERSION


class Exposure:
    """Count transitions into High/Critical, including repeats after de-escalation."""

    def __init__(self):
        self.invalid = set()
        self.evaluations = 0
        self.high = False
        self.alerts = 0
        self.onsets = []

    def observe(self, result):
        self.evaluations += 1
        if (
            result.is_telemetry_degraded
            or result.evaluation_errors
            or not result.risk
            or not result.risk.severity
            or result.risk.limitations
        ):
            self.invalid.add("incomplete_evaluation")
            return
        high = result.risk.severity in {"high", "critical"}
        if high and not self.high:
            self.alerts += 1
            self.onsets.append(result.evaluated_at_utc.isoformat())
        self.high = high

    def check(self, stats, *, running=True):
        if running and (stats.active_watchers != 1 or stats.health != "healthy"):
            self.invalid.add("watcher_unhealthy")
        if (
            stats.known_application_dropped
            or stats.kernel_overflow_count
            or stats.permanently_failed_events
            or stats.worker.normalization_failures
            or stats.worker.unexpected_errors
            or stats.total_rejected
        ):
            self.invalid.add("collection_loss")

    def report(self, elapsed):
        issues = (
            sorted(self.invalid)
            if self.evaluations
            else sorted(self.invalid | {"no_evaluations"})
        )
        hours = elapsed / 3600 if not issues else 0
        return dict(
            model=VERSION,
            source="live_windows",
            elapsed_seconds=elapsed,
            valid_hours=hours,
            evaluations=self.evaluations,
            high_episodes=self.alerts,
            issues=issues,
            episode_starts_utc=self.onsets,
            high_episodes_per_day=endpoint_rate(self.alerts, hours)
            if hours >= 24
            else None,
        )


def reviewed_rate(report, false_episodes):
    """Compute a rate only after independent review of the measured episodes."""
    if (
        report["source"] != "live_windows"
        or report["issues"]
        or report["valid_hours"] < 24
    ):
        raise ValueError("A complete live observation of at least 24 hours is required")
    if (
        type(false_episodes) is not int
        or not 0 <= false_episodes <= report["high_episodes"]
    ):
        raise ValueError("Invalid reviewed false episode count")
    return endpoint_rate(false_episodes, report["valid_hours"])


def observe_folder(path, seconds):
    if not 1 <= seconds <= 604800:
        raise ValueError("Duration must be between 1 second and 7 days")
    root = MonitoredRoot(root_id="observation", path=path.resolve(strict=True))
    runtime = Runtime()
    sample = Exposure()
    runtime.engine.add_listener(sample.observe)
    runtime.start([root])
    try:
        start = time.monotonic()
        began = datetime.now(UTC)
        last = start
        while True:
            sample.check(runtime.flush())
            now = time.monotonic()
            if now - last > 3:
                sample.invalid.add("sampling_gap")
            last = now
            if now - start >= seconds:
                break
            time.sleep(min(1, seconds - (now - start)))
    finally:
        stats = runtime.stop()
    sample.check(stats, running=False)
    if stats.current_queue_depth:
        sample.invalid.add("undrained_queue")
    return sample.report(now - start) | dict(
        started_utc=began.isoformat(), events=stats.worker.events_delivered
    )
