"""Central ransomware behaviour detection engine for Kuyebiko.

Integrates SlidingWindowCorrelator, SignalRegistry, and foundational behaviour
evaluators to evaluate normalized FileEvent streams, isolate monitored roots,
account for telemetry degradation, and produce explainable DetectionResults.
"""

import logging
import threading
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from kuyebiko.detection.advanced.contracts import (
    SourceHealth,
    TelemetryCapability,
    source_health,
)
from kuyebiko.detection.correlation import CorrelationEngine
from kuyebiko.detection.models import (
    DetectionOutcome,
    DetectionResult,
    SignalFamily,
)
from kuyebiko.detection.multi_horizon import MultiHorizonSlidingWindow
from kuyebiko.detection.registry import SignalRegistry
from kuyebiko.detection.risk import score_window
from kuyebiko.detection.signals.burst_write import BurstWriteSignalEvaluator
from kuyebiko.detection.signals.data_destruction import DataDestructionSignalEvaluator
from kuyebiko.detection.signals.delete_ratio import DeleteRatioSignalEvaluator
from kuyebiko.detection.signals.directory_traversal import (
    DirectoryTraversalSignalEvaluator,
)
from kuyebiko.detection.signals.extension_convergence import (
    ExtensionConvergenceSignalEvaluator,
)
from kuyebiko.detection.signals.filesystem_discovery import (
    FilesystemDiscoverySignalEvaluator,
)
from kuyebiko.detection.signals.in_place_transformation import (
    InPlaceTransformationSignalEvaluator,
)
from kuyebiko.detection.signals.indicator_removal import IndicatorRemovalSignalEvaluator
from kuyebiko.detection.signals.low_and_slow import LowAndSlowSignalEvaluator
from kuyebiko.detection.signals.recovery_inhibition import (
    RecoveryInhibitionSignalEvaluator,
)
from kuyebiko.detection.signals.rename_ratio import RenameRatioSignalEvaluator
from kuyebiko.detection.window import SlidingWindowCorrelator
from kuyebiko.models.events import EventSource, EventType, FileEvent, TelemetryQuality
from kuyebiko.processing.contracts import EventConsumer
from kuyebiko.processing.ordering import EventOrderingMetadata

if TYPE_CHECKING:
    from kuyebiko.collectors.attribution import OptionalTelemetry

logger = logging.getLogger("kuyebiko.detection.engine")


class DetectionEngine(EventConsumer):
    """Orchestrates correlation windows, signal dispatch, and detection outcomes."""

    def __init__(
        self,
        correlator: SlidingWindowCorrelator | MultiHorizonSlidingWindow | None = None,
        registry: SignalRegistry | None = None,
        auto_register_default_signals: bool = True,
        detection_family_threshold: int = 2,
        eval_interval_events: int = 1,
        correlation_engine: CorrelationEngine | None = None,
        replay: bool = False,
        batch_mutations: bool = False,
        attribution: "OptionalTelemetry | None" = None,
    ) -> None:
        """Initialize detection engine with correlator, registry, and policies.

        Args:
            correlator: SlidingWindowCorrelator instance (or default if None).
            registry: SignalRegistry instance (or default if None).
            auto_register_default_signals: Whether to register foundational signals.
            detection_family_threshold: Minimum triggered signal families required
                for confirmed DETECTION (default 2). 1 family yields SUSPICIOUS.
            eval_interval_events: Evaluation throttling interval (default 1).
            correlation_engine: CorrelationEngine instance for multi-signal analysis.
        """
        if detection_family_threshold < 1:
            raise ValueError(
                "detection_family_threshold must be at least 1, "
                f"got {detection_family_threshold}"
            )
        if eval_interval_events < 1:
            raise ValueError(
                f"eval_interval_events must be at least 1, got {eval_interval_events}"
            )

        self._correlator = (
            correlator if correlator is not None else SlidingWindowCorrelator()
        )
        self._registry = registry if registry is not None else SignalRegistry()
        self._detection_family_threshold = detection_family_threshold
        self._eval_interval_events = eval_interval_events
        self._correlation_engine = (
            correlation_engine
            if correlation_engine is not None
            else CorrelationEngine(
                detection_family_threshold=detection_family_threshold
            )
        )

        if replay and attribution is not None:
            raise ValueError("Replay cannot use live attribution")
        self.attribution = attribution
        self.replay = replay
        self._batch_mutations = batch_mutations
        self._roots: dict[str, None] = {}
        self._evidence_listeners = []
        self._listeners: list[Callable[[DetectionResult], None]] = []
        self._lock = threading.RLock()
        self._latest_results: dict[str, DetectionResult] = {}
        self._telemetry_degraded_by_root: dict[str, tuple[bool, str | None, bool]] = {}
        self._events_since_eval: dict[str, int] = {}

        if auto_register_default_signals:
            self._register_foundational_signals()

    @property
    def correlator(self) -> SlidingWindowCorrelator | MultiHorizonSlidingWindow:
        return self._correlator

    @property
    def registry(self) -> SignalRegistry:
        return self._registry

    @property
    def correlation_engine(self) -> CorrelationEngine:
        return self._correlation_engine

    @property
    def eval_interval_events(self) -> int:
        return self._eval_interval_events

    @eval_interval_events.setter
    def eval_interval_events(self, value: int) -> None:
        if value < 1:
            raise ValueError(f"eval_interval_events must be at least 1, got {value}")
        self._eval_interval_events = value

    def _register_foundational_signals(self) -> None:
        """Register the five foundational ransomware behavioural signals."""
        signals = [
            BurstWriteSignalEvaluator(),
            RenameRatioSignalEvaluator(),
            DeleteRatioSignalEvaluator(),
            DirectoryTraversalSignalEvaluator(),
            ExtensionConvergenceSignalEvaluator(),
        ]
        for sig in signals:
            try:
                self._registry.register(sig)
            except ValueError:
                pass  # already registered

    def register_advanced_signals(self) -> None:
        """Register the Phase 5 advanced ransomware behavioural signals."""
        signals = [
            RecoveryInhibitionSignalEvaluator(),
            DataDestructionSignalEvaluator(),
            FilesystemDiscoverySignalEvaluator(),
            IndicatorRemovalSignalEvaluator(),
            InPlaceTransformationSignalEvaluator(),
            LowAndSlowSignalEvaluator(),
        ]
        for sig in signals:
            try:
                self._registry.register(sig)
            except ValueError:
                pass  # already registered

    def add_evidence_listener(self, listener):
        """Supply the exact observation snapshot to nonblocking storage listeners."""
        with self._lock:
            self._evidence_listeners.append(listener)

    def add_listener(self, listener: Callable[[DetectionResult], None]) -> None:
        """Subscribe a callable listener for completed DetectionResult notifications."""
        if not callable(listener):
            raise TypeError("listener must be callable")
        with self._lock:
            self._listeners.append(listener)

    def _track(self, root_id: str):
        with self._lock:
            if (
                root_id not in self._roots
                and len(self._roots) >= self._correlator.root_limit
            ):
                self.remove_root(next(iter(self._roots)))
            self._roots.pop(root_id, None)
            self._roots[root_id] = None

    def set_root_telemetry_status(
        self,
        root_id: str,
        is_degraded: bool,
        reason: str | None = None,
        uncounted_kernel_loss: bool = False,
    ) -> None:
        """Record upstream telemetry degradation state for a monitored root."""
        with self._lock:
            self._track(root_id)
            self._telemetry_degraded_by_root[root_id] = (
                is_degraded,
                reason,
                uncounted_kernel_loss,
            )

    def handle_event(
        self,
        event: FileEvent,
        ordering: EventOrderingMetadata | None = None,
    ) -> None:
        """EventConsumer interface implementation for pipeline integration."""
        self.process_event(event, ordering)

    def process_event(
        self,
        event: FileEvent,
        ordering: EventOrderingMetadata | None = None,
        now_monotonic_ns: int | None = None,
    ) -> DetectionResult | None:
        """Ingest event, update correlation window, and execute an evaluation cycle."""
        if (event.source == EventSource.SIMULATOR) != self.replay:
            raise ValueError("Observation source does not match engine mode")
        root_id = event.root_id
        self._track(root_id)
        clock_ns = (
            now_monotonic_ns if now_monotonic_ns is not None else event.monotonic_ns
        )

        accepted = self._correlator.add_event(
            event=event,
            ordering=ordering,
            now_monotonic_ns=clock_ns,
        )

        if accepted is False:
            return self.get_latest_result(root_id)

        if event.quality == TelemetryQuality.DEGRADED:
            self.set_root_telemetry_status(
                root_id=root_id,
                is_degraded=True,
                reason="event_telemetry_quality_degraded",
            )

        with self._lock:
            count = self._events_since_eval.get(root_id, 0) + 1
            self._events_since_eval[root_id] = count

            # Evaluate if interval reached or event is a high-priority mutation
            should_eval = count >= self._eval_interval_events or (
                not self._batch_mutations
                and event.event_type
                in (
                    EventType.RENAMED,
                    EventType.DELETED,
                )
            )
            if should_eval:
                self._events_since_eval[root_id] = 0

        if should_eval:
            return self.evaluate_root(root_id, now_monotonic_ns=clock_ns)

        return self.get_latest_result(root_id)

    def evaluate_root(
        self,
        root_id: str,
        now_monotonic_ns: int | None = None,
        target_signals: Sequence[str] | None = None,
        extra_config: dict[str, Any] | None = None,
    ) -> DetectionResult:
        """Execute behaviour evaluation cycle for a specific root."""
        with self._lock:
            degraded_info = self._telemetry_degraded_by_root.get(
                root_id, (False, None, False)
            )

        if (
            not self.replay
            and extra_config
            and set(extra_config).intersection(
                {
                    "process_events",
                    "event_log_events",
                    "discovery_events",
                    "available_capabilities",
                    "source_health",
                    "horizons",
                    "multi_horizon_stats",
                    "configured_horizons",
                }
            )
        ):
            raise ValueError("Auxiliary fixtures require replay mode")
        is_degraded, deg_reason, uncounted_loss = degraded_info

        context = self._correlator.get_context(
            root_id=root_id,
            now_monotonic_ns=now_monotonic_ns,
            is_telemetry_degraded=is_degraded,
            degradation_reason=deg_reason,
            uncounted_kernel_loss=uncounted_loss,
            config=extra_config or {},
        )

        now_utc = datetime.now(UTC)

        if context is None:
            risk = score_window(None, [], self._registry, 0)
            res = DetectionResult(
                risk=risk,
                evaluation_id=str(uuid4()),
                root_id=root_id,
                outcome=DetectionOutcome.INSUFFICIENT_TELEMETRY,
                telemetry_coverage=0.0,
                explanation=risk.summary(),
                evidence_completeness=0,
                evaluated_at_utc=now_utc,
                window_start_utc=now_utc,
                window_end_utc=now_utc,
                window_duration_seconds=self._correlator.window_duration_seconds,
                total_events_evaluated=0,
                signal_results=[],
                triggered_signal_ids=[],
                triggered_signal_families=[],
                evaluation_errors=[],
                is_telemetry_degraded=is_degraded or uncounted_loss,
                degradation_reasons=[deg_reason] if deg_reason else [],
            )
            self._notify_result(res)
            return res

        health = source_health(context)
        if health[TelemetryCapability.FILESYSTEM_METADATA] != SourceHealth.HEALTHY:
            context = context.model_copy(
                update={
                    "is_telemetry_degraded": True,
                    "degradation_reason": context.degradation_reason
                    or "filesystem_metadata_unavailable",
                }
            )
            target_signals = []
        # Execute registered evaluators in isolation
        signal_results, errors = self._registry.evaluate_all(
            context=context,
            target_signals=target_signals,
        )

        (
            outcome,
            confidence_score,
            severity_score,
            telemetry_coverage,
            evidence_completeness,
            dedup_evidence,
            _legacy_explanation,
        ) = self._correlation_engine.evaluate_correlation(
            context=context,
            signal_results=signal_results,
            evaluation_errors=errors,
        )

        risk = score_window(
            context, signal_results, self._registry, telemetry_coverage, errors
        )
        if risk.score is None and not errors:
            outcome = DetectionOutcome.INSUFFICIENT_TELEMETRY
        triggered_signals: list[str] = [
            sr.signal_id for sr in signal_results if sr.triggered
        ]
        triggered_families_set: set[SignalFamily] = {
            sr.family for sr in signal_results if sr.triggered
        }
        triggered_families = sorted(list(triggered_families_set), key=lambda f: f.value)

        deg_reasons: list[str] = []
        if context.degradation_reason:
            deg_reasons.append(context.degradation_reason)

        auxiliary = {}
        if self.attribution is not None:
            auxiliary = self.attribution.describe(context)
        det_result = DetectionResult(
            risk=risk,
            evaluation_id=str(uuid4()),
            root_id=root_id,
            outcome=outcome,
            evaluated_at_utc=now_utc,
            window_start_utc=context.window_start_utc,
            window_end_utc=context.window_end_utc,
            window_duration_seconds=context.window_duration_seconds,
            total_events_evaluated=len(context.events),
            signal_results=signal_results,
            triggered_signal_ids=triggered_signals,
            triggered_signal_families=triggered_families,
            evaluation_errors=errors,
            is_telemetry_degraded=context.is_telemetry_degraded,
            degradation_reasons=deg_reasons,
            confidence_score=confidence_score,
            severity_score=severity_score,
            telemetry_coverage=telemetry_coverage,
            evidence_completeness=evidence_completeness,
            contributing_event_ids=dedup_evidence.unique_event_ids,
            explanation=risk.summary(),
            metadata={
                **auxiliary,
                "mode": "replay" if self.replay else "live",
                "source_health": {
                    cap.value: state.value for cap, state in health.items()
                },
                "events_per_second": context.stats.events_per_second,
                "unique_directories": len(context.stats.unique_directories),
                "unique_extensions": len(context.stats.unique_extensions),
                "unique_relative_paths": len(context.stats.unique_relative_paths),
                "explanation_markdown": risk.markdown(outcome.value),
                "shared_evidence_count": len(dedup_evidence.shared_event_ids),
                "unique_evidence_count": dedup_evidence.total_unique_events,
            },
        )

        self._notify_result(det_result, context)
        return det_result

    def _notify_result(self, result: DetectionResult, context=None) -> None:
        """Store latest result and notify subscribed listeners."""
        with self._lock:
            self._track(result.root_id)
            self._latest_results[result.root_id] = result
            listeners = list(self._listeners)
            sinks = list(self._evidence_listeners)
        for sink in sinks:
            try:
                sink(result, context)
            except Exception:
                logger.exception("Evidence listener failed")

        for listener in listeners:
            try:
                listener(result)
            except Exception as exc:
                logger.exception("Detection listener raised exception: %s", exc)

    def get_latest_result(self, root_id: str) -> DetectionResult | None:
        """Retrieve most recent detection result for a root."""
        with self._lock:
            return self._latest_results.get(root_id)

    def remove_root(self, root_id: str) -> None:
        with self._lock:
            self._roots.pop(root_id, None)
            self._correlator.remove_root(root_id)
            self._latest_results.pop(root_id, None)
            self._events_since_eval.pop(root_id, None)
            self._telemetry_degraded_by_root.pop(root_id, None)

    def clear(self) -> None:
        """Clear all correlation windows, cached results, and telemetry state."""
        with self._lock:
            self._roots.clear()
            self._correlator.clear()
            self._latest_results.clear()
            self._telemetry_degraded_by_root.clear()
            self._events_since_eval.clear()
