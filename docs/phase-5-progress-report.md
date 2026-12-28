# Phase 5 engineering record

## Step 5.9 remediation

Baseline `3e3ef23`. The [validation report](phase-5-validation-report.md)
supersedes the original Step 5.8 accuracy and scaling claims. Phase 6 is
process attribution and recovery monitoring. Incident storage follows in Phase 8.

| Finding | Change and verification |
| --- | --- |
| R1 | The normalizer signs the normalized pair, root, event ID, source, timestamps, directory flag and sequence with a process-local key. Consumers recheck the event. Legacy path-only records are untrusted. See test_rename_provenance and test_remediation. |
| R2-R3 | Correlation and advanced signals use the same source declarations. Explicit health overrides availability. Auxiliary fixtures require replay and are checked for type, root, time and duplicate IDs. No live auxiliary adapter is enabled. |
| R4 | Scratch discounts require directory and artifact context. Tests cover Git objects, cache cleanup and documents under a nested build folder. |
| R5-R6 | Weak backup indicators cannot trigger alone. Command evidence requires a matching image token. Discovery discounts require a verified identity flag, PID and start time in typed fixtures. Live identity verification awaits Phase 6. |
| R7 | Duplicate IDs retained in active windows do not schedule another evaluation. Correlation retains distinct evidence IDs. Removing a root clears engine caches. Deduplication is bounded to the active session and retained evidence. |
| R8 | Both correlators require observed intervals after loss. Each horizon recovers separately. The combined result stays degraded while any horizon is incomplete. Bounded loss bookkeeping conservatively marks uncertain history. |
| R9 | The foreground runtime registers all signals and drains sparse batches. Native integration tests exercise temporary files. The benchmark uses concurrent synthetic producers and one worker. |
| R10 | Log fixtures require the expected provider, channel and event code. Generic exported EVTX files do not qualify. |
| R11 | The corpus reports separate broad and strict confusion matrices. A separate 24-second fixture exercises temporal persistence. |
| R12 | The native lifecycle test waits for a readiness probe and specific path/action pairs, including both rename notifications. |

### Operating limits

The live loop polls health and flushes pending work every 250 ms when the
worker lock is available. Each batch evaluates at most 256 new events per
root before a scheduled evaluation. The queue and each horizon hold up to
10,000 records. An overflow can reduce the observation span. Aggregate loss
can conservatively degrade all roots. A source state is evidence reported by
the collector, never proof that Windows delivered every change. The in-process
signature does not protect against an attacker controlling the process.
No background service, persistent incident lifecycle or real malware testing
is included in this phase.

## Historical Step 5.8 test inventory

The following counts describe the earlier baseline only.

| Area | Tests | Count | Passed |
| --- | --- | --- | --- |
| Advanced Contracts (5.1) | `tests/unit/test_advanced_contracts.py` | 8 | 100% |
| Recovery Inhibition (5.2) | `tests/unit/test_recovery_inhibition.py` | 8 | 100% |
| Data Destruction (5.3) | `tests/unit/test_data_destruction.py` | 7 | 100% |
| Filesystem Discovery (5.4) | `tests/unit/test_filesystem_discovery.py` | 7 | 100% |
| Indicator Removal (5.5) | `tests/unit/test_indicator_removal.py` | 8 | 100% |
| Multi-Horizon Window (5.6) | `tests/unit/test_multi_horizon.py` | 4 | 100% |
| In-Place Transformation (5.6) | `tests/unit/test_in_place_transformation.py` | 7 | 100% |
| Low-and-Slow Activity (5.6) | `tests/unit/test_low_and_slow.py` | 5 | 100% |
| Benign Discrimination (5.6) | `tests/unit/test_benign_workload_discrimination.py` | 10 | 100% |
| Signal Relationships (5.7) | `tests/unit/test_signal_relationships.py` | 4 | 100% |
| Evidence Deduplication (5.7) | `tests/unit/test_evidence_deduplication.py` | 3 | 100% |
| Multi-Signal Correlation (5.7) | `tests/unit/test_multi_signal_correlation.py` | 4 | 100% |
| Explainability Engine (5.7) | `tests/unit/test_explainability.py` | 2 | 100% |
| Correlated Pipeline 12 Scenarios (5.7) | `tests/integration/test_correlated_detection_pipeline.py` | 12 | 100% |
| Full Synthetic Corpus (5.8) | `tests/integration/test_phase5_synthetic_corpus.py` | 1 | 100% |
| Integration & Reliability Suites | `tests/integration/*` | 44 | 100% |
| Foundational Signals, Pipeline & Collectors | `tests/unit/*` | 292 | 100% |
| **Total** | **All 46 test suites** | **426** | **100%** |
