# Phase 5.9 validation

Local Windows 11 build 26300, Python 3.14.4. Run commands from the checkout
with the development environment active. Results are local observations.

## Labelled regression corpus

Run `python -m pytest -qs tests/integration/test_phase5_synthetic_corpus.py`.
The test prints one final classification per scenario. Each row below uses
the same threshold for both classes. Evaluation errors and insufficient
telemetry invalidate the run.

| Positive threshold | TP | FP | TN | FN | Precision | Recall | False positive rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Suspicious activity or detection | 8 | 5 | 5 | 0 | 61.54% | 100% | 50% |
| Detection only | 3 | 0 | 10 | 5 | 100% | 37.5% | 0% |

Installation, uninstallation, Git activity, sync and temporary cleanup
produced intermediate observations. Copying, database writes, log rotation,
document editing and indexing produced no detection. Mass deletion, recovery
artifact deletion, recovery command metadata, log clearing metadata and
enumeration produced intermediate observations. The 12-second modification
sequence, in-place edits and combined scenario reached detection. The
12-second sequence fired burst and in-place signals. A separate regression
extends the sequence to 24 seconds and requires the persistence signal.

The original report mixed two thresholds. Its joint 100% precision and
recall claim is withdrawn. These 18 development fixtures measure neither
held-out performance nor false alerts per endpoint-day. The precision at
the strict threshold rests on only three positive predictions.

## Processing benchmark

Run `python scripts/benchmark_phase5.py`. A producer per root submits unique
synthetic modification notifications to the real ingestion queue. Timing
includes generation, normalization, detection, drain and final evaluation.
The benchmark excludes native notification delivery, disk writes and UI.
It uses batches of 256 and flushes the final partial batch at shutdown.

| Roots | Accepted / processed | Queue peak | Drops / failures | Degraded / evaluations | Events/s | p95 batch ms | CPU s | Peak working set bytes |
| --- | --- | ---: | --- | --- | ---: | ---: | ---: | ---: |
| 1 | 10000 / 10000 | 9232 | 0 / 0 | 0 / 40 | 1718.7 | 4816.67 | 4.547 | 79966208 |
| 4 | 10000 / 10000 | 9417 | 0 / 0 | 0 / 40 | 1764.4 | 4403.96 | 2.750 | 112648192 |

Batch latency starts at the first submitted event in the batch and ends
at the result callback. Peak working set is process-lifetime memory, so
the second run includes the first run. Queue peaks exceeded 90% of capacity.
These short bursts do not establish sustained throughput, a memory ceiling,
or absence of contention. The old per-event benchmark used allocation
tracing and a different workload. Its figures are not directly comparable.

## Verification

The Windows suite passed 453 tests with 94% statement coverage. Native
integration tests use temporary roots. Long-duration stability, real
endpoint false-alert burden and release efficacy remain unmeasured.
