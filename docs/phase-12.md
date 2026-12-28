# Phase 12 · Benchmark and validation report

> Historical policy 7.0.0, available at commit `0a7395f`. See the [current calibration report](phase-12-5-1.md) for policy 12.5.1.

**Model 7.0.0 missed 15 of 25 positive traces at High or Critical.**
Lowering the threshold to Medium recovered five cases and flagged 25 of
35 benign traces. Keep these results in mind when reviewing the dashboard.
The model and its thresholds were unchanged during this evaluation.

## Reproduce

From the repository root with the editable install active, run

```powershell
kuyebiko validate
kuyebiko validate --performance
python -m pytest tests/integration/test_phase12.py
```

The first command emits a JSON report for the in-memory corpus. The second
adds resource measurements, a deliberate queue overflow, SQLite timing and
a Windows watcher exercise. Expect a queue-full warning on stderr. It creates
a private temporary database and, on Windows, a separate temporary folder
with twelve harmless new documents. Both are removed after use. It takes
no folder argument and does not open the configured incident database.

The [recorded run](phase-12-results.json) includes configuration, seeds,
trace digests, runtime and hardware metadata, per-case decisions, errors
in expectations, family votes, intervals and performance measurements.
The regression test compares deterministic decisions and policy settings
with this snapshot. Timing and machine-dependent fields are excluded.

## Detection results

| Minimum severity | TP | FP | TN | FN | Precision | Recall | False positive rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| High | 10 | 0 | 35 | 15 | 100% | 40% | 0% |
| Medium | 15 | 25 | 10 | 10 | 37.5% | 60% | 71.4% |

Each independent replay runtime contributes one final decision. Gated
severity determines the alert, including for benign traces. Medium is the
incident creation threshold. The primary High threshold applies equally to
both labels. Among the 60 labelled cases, the descriptive 95% Wilson
intervals at High are 72.2–100% precision, 23.4–59.3% recall and 0–9.9%
false positive rate. Five seeds per template are correlated. These
intervals describe a small synthetic sample and cannot establish field
accuracy.

- Distributed and staged changes reached High and Critical respectively.
  All five mixed-loss cases stopped at Medium with 59 points. Slow rewrites
  and bulk loss stayed Low across all seeds.
- Compile, backup, sync, installation and photo export produced the 25
  benign Medium decisions. Document editing and cleanup stayed below Medium.
- Five ambiguous migrations were excluded by design. One reached High and
  four reached Medium. The ten fault cases were also excluded. Injected gaps
  capped five decisions at Low. Missing filesystem telemetry left five
  cases without a score. Unscorable cases are never counted as true negatives.

Corpus 12.1 freezes 15 workload groups across seeds 12107, 12211, 12323,
12437 and 12547. Each group specifies intent, expected severity band and
minimum independent evidence families before replay. The generator is
separate from Phase 5 development, Phase 7 calibration and Phase 11 demos.
It exercises related behavior patterns, so it is a synthetic holdout,
not an independent external evaluation. Treat these published cases as
regressions after this run. Use new groups and seeds for future calibration
checks. Earlier reports use different labels or timing boundaries and do
not establish a comparable baseline.

Every case has a unique ID and SHA-256 digest of the ordered synthetic
notifications. Of 8,625 submitted notifications, 6,546 normalized events
were expected and delivered. Two halves of a rename produce one event.
The worker uses a 10,000-entry queue, 256-event batches and a final flush.
The fault cases re-evaluate the same window with a controlled limitation.
The ordinary metadata-only profile has one of four capabilities available.
Process execution, event logs and file reads were unavailable. Full queue
delivery cannot establish full endpoint visibility.

## Performance on the recorded Windows 11 host

Python 3.14.4, AMD64, 12 logical processors. One run per workload.
The replay producer submits modifications in round-robin root order.
The 10, 60 and 300 second windows each hold up to 10,000 events per root.
The runtime supports 100 roots. This run exercises up to four.

| Workload | Processed / submitted | Peak queue | Events/s | Pipeline p95 | Evaluation p95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Moderate, 4 ms pacing | 250 / 250 | 1 | 211 | 0.48 ms | 4.10 ms |
| Unpaced, one root | 10,000 / 10,000 | 9,054 | 3,447 | 2,359 ms | 114 ms |
| Unpaced, four roots | 10,000 / 10,000 | 8,978 | 8,938 | 875 ms | 27 ms |
| Forced saturation | 34 / 35 | 32 | — | — | — |

Pipeline timing starts at notification construction and ends at consumer
entry. Evaluation timing wraps the detector call. Throughput includes drain.
Each unpaced run produced 40 evaluations. Moderate load produced only one.
The one-root run demonstrates backlog even with zero drops. The short
bursts do not establish sustainable throughput. Process CPU consumed 93.7%
and 100.6% of one core in the one- and four-root bursts. Windows process
peak working set reached 136 MiB through these profiles. A separate traced
1,000-event replay peaked at 3.77 MiB of Python allocations. The two-second
idle sample registered zero CPU ticks, too short to certify the idle goal.

The saturation exercise holds the first delivery, fills a 32-entry queue,
forces one drop and submits a probe after draining. The queue recovered
and the evaluation retained the loss marker. This drill uncovered a gap
that could clear before evaluation. The runtime now records it in the
continuity ledger immediately. The native watcher exercise observed all
12 document paths, delivered 24 events and reported Informational with
no application drops or kernel overflows.

### Qualifying window to incident

Twenty Phase 11 mixed replays with seeds 1700–1719 exercise the real
background writer against one disposable database. A batch of 62 events
aligns evaluation with the final notification. Each sample starts immediately
before submitting that notification and ends at the result listener or
after the transaction commits. Repeated windows may update an existing case.

| Destination | p50 | p95 | p99 |
| --- | ---: | ---: | ---: |
| Result listener | 9.3 ms | 11.1 ms | 29.6 ms |
| SQLite commit | 92.8 ms | 116.9 ms | 165.0 ms |

Nearest-rank p99 is the maximum of 20 observations. These timings exclude
time to accumulate qualifying evidence, OS collection, desktop refresh and
operator response. A growing ledger and concurrent activity can add delay.

## Release objectives

The 90% recall target was missed. The point estimate for High precision
exceeded 90% on only ten alerts. Scenario traceability reached 75/75.
The target of at most one false High or Critical alert per benign endpoint-day
remains unmeasured. No continuous benign exposure was collected. The
report leaves that rate null instead of extrapolating from virtual time.
Prioritize the three missed positive groups, benign Medium alert volume,
long-running endpoint observation and sustained backlog tests before release.
