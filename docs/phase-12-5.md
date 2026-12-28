# Phase 12.5 · Detection calibration and optimization

> Historical results at commit `96dd3d8`. [Policy 12.5.1](phase-12-5-1.md) restores the three-family High gate.

Policy 12.5.0 recovered the three previously missed synthetic groups at High.
**Ten alerts still lack three independent evidence families.** Treat these
as requests for investigation. The detector cannot establish malicious intent
from file metadata alone.

## Detection results

| Dataset | Positive at High or above | Benign at High or above | Benign at Medium or above | Ambiguous at High or above |
| --- | ---: | ---: | ---: | ---: |
| [Original Phase 12](phase-12-results.json) | 10/25 | 0/35 | 25/35 | 1/5 |
| [Same traces with policy 12.5.0](phase-12-5-results.json) | 25/25 | 0/35 | 0/35 | 0/5 |
| Additional scenarios on first evaluation | 15/20 | 0/35 | 6/35 | 5/5 |
| [Additional scenarios after calibration](phase-12-5-holdout.json) | 20/20 | 0/35 | 6/35 | 5/5 |

Tests compare the original IDs, trace hashes, labels, bands and minimum
family counts with the published baseline. The additional set uses 14
workloads and five disjoint seeds. The first policy draft gave mass loss
50 extra points and scored 59 on both purge groups. The final weight of
60 raised both to 62. Since that change followed review of both sets,
the final figures describe regression tests. An untouched external dataset
is still needed to estimate generalization. Seeds within each group are
related. The JSON Wilson intervals are descriptive.

Each dataset excludes five ambiguous and ten fault cases from classification.
All five ambiguous bulk edits resembled sustained rewrites and reached High
with Low confidence. Five catalog updates and one mirror copy reached Medium.
Each gap stayed at Low and each missing source yielded insufficient evidence.
No continuous benign endpoint exposure was collected. False alerts per
endpoint-day remain unknown. A supervised soak should log healthy monitored
hours and independently reviewed false High or Critical alerts, excluding
collection gaps. Report 24 times that count divided by healthy hours.

## Decision rules

General volume, directory spread and rename patterns require supporting
transformation, destruction or interference evidence for Medium and above.
The normal High floor remains 60. Destruction with extension convergence
and recovery inhibition or indicator removal adds 5 to destruction weight.

Two impact patterns can qualify at High with one independent family and
at least 95% applicable policy coverage. Both require a primary indicator,
complete supporting evidence and healthy observations. Each requires
distinct document or image paths supported by evaluator event IDs across
at least five directories, accounting for at least 70% of window events.

* Mass loss requires the deletion ratio and destruction signals, at least
  45 deleted document paths and modifications to five other paths. It adds
  60 to destruction weight. The original bulk loss has two independent
  families and Moderate confidence.
* Sustained rewrites require the low-and-slow signal, 30 modified document
  paths spanning at least 35 seconds and activity in four distinct ten-second
  buckets. This adds 75 to persistence weight. The original slow rewrite
  has one independent family and Low confidence.

These heuristic adjustments increase both earned and possible points.
The decision records the adjustment, counts and effective gates. Confidence
and policy coverage use the original evidence. Critical still requires four
families. The original ten family-count misses remain in `expectation_misses`.

## Performance on Windows

The detector reuses ordered window indexes for modification-only activity,
checks recovery path indexes before scanning individual events and retains
full scans for unindexed contexts. The incident writer wakes on submission
and shutdown while preserving periodic maintenance.

[Paired local replay](phase-12-5-comparison.json) used separate processes
in baseline, candidate, candidate, baseline order. Each ran 10,000 events
per burst and 20 mixed incident transactions with the same Python environment.
Values below are the ranges across two runs per version.

| Measure | 0a7395f | 12.5.0 |
| --- | ---: | ---: |
| One root, events/s | 2,665–2,682 | 6,625–6,866 |
| Four roots, events/s | 5,490–5,744 | 9,102–9,630 |
| One root, pipeline p95 | 3,061–3,159 ms | 1,117–1,145 ms |
| Four roots, pipeline p95 | 1,358–1,366 ms | 751–799 ms |
| SQLite commit p95 | 142–145 ms | 97–109 ms |

The [performance run](phase-12-5-results.json) paced 30,000 modifications
at 2,000/s in batches of 100. All arrived. Queue depth peaked at 320 and
returned to zero at all 14 one-second samples. Pipeline p95 was 49.3 ms.
**79 evaluations were degraded** as history exceeded the 10,000-event
per-horizon cap. A busy root can still lose detection coverage even when
ingestion keeps up. The bounded history and loss markers remain enabled.
Throughput describes delivery only. The separate saturation test deliberately
dropped one event and retained its gap marker after recovery. The native
watcher saw all 12 disposable paths with no overflow.

## Reproduce

```powershell
kuyebiko validate --performance
kuyebiko validate --holdout
python -m pytest tests/integration/test_phase12.py tests/integration/test_calibration.py
```

Expect one intentional queue-full warning with performance profiling.
Host load affects timings. For the paired comparison use the same environment
at each revision and call `workload("sustained", 10000)`,
`workload("multi_root", 10000, roots=4)` and `latency()` from
`kuyebiko.application.profiling` in order.
