# Phase 12.5 follow-up · Evidence quality and live measurement

Kuyebiko watches real Windows filesystem notifications in selected folders.
It also has an isolated synthetic replay mode. It can identify behavior
consistent with file damage. It cannot identify a malware binary, stop a
process, prevent file changes or restore files.

## Why High recall fell

[Policy 12.5.0](phase-12-5.md) allowed a single high-impact behavior to
reach High. Sustained legitimate edits and suspicious rewrites can produce
the same events. Version 12.5.1 keeps the impact score and requires three
independently supported families for High. With only one or two families,
an otherwise qualifying impact pattern opens a Medium incident for review.
The decision explains the failed gate. Critical continues to require four.

| Replay | Positive High or above | Positive Medium or above | Benign Medium or above | Ambiguous High or above |
| --- | ---: | ---: | ---: | ---: |
| [Original](phase-12-5-1-results.json) | 15/25 | 25/25 | 0/35 | 0/5 |
| [Additional](phase-12-5-1-holdout.json) | 10/20 | 20/20 | 6/35 | 0/5 |

All five ambiguous bulk edits remained visible at Medium. Neither dataset
produced a benign High. Ten positives per set missed their requested High
band. These traces lack independent corroboration. Raising their confidence
would require additional evidence, such as separately verified process
activity. No labels or minimum evidence requirements were changed.
Both datasets informed development and cannot establish field accuracy.

## Performance boundary

The runtime now retains at most 32,768 events per root per horizon,
allocated as events arrive. The ingestion queue still holds 10,000.
A 30,000-event run targeting 2,000 events/s delivered all events and
reported zero degraded evaluations out of 118, down from 79. Pipeline
p95 was 84.6 ms, up from 49.3 ms in the previous recorded run. Process
peak working set through the paced profile reached about 213 MiB.
A larger history costs memory and processing time. Longer bursts can still
exhaust it. Regression tests check that capacity loss remains visible and
caps severity. This profile does not certify sustained throughput.

## Live measurement

Use one representative, supervised benign workload on a Windows endpoint.
Restrict the scope to an authorized folder. Keep the machine awake and
save output outside the watched folder. The observation runs in the
foreground and recursively monitors that folder without persistence.

```powershell
kuyebiko observe "C:\YourTestFolder" --seconds 86400 | Set-Content -Encoding utf8 observation.json
```

One episode starts when a decision enters High or Critical and ends when
an evaluation drops below High. Repeated High evaluations count once.
The report includes counts and UTC episode starts, without file paths.
An empty run, missing watcher, loss, incomplete evaluation, sampling gap
over three seconds or undrained queue invalidates the run. The command
returns a nonzero exit code for invalid runs. Runs shorter than a day
provide counts only.

Compare each episode time against an independent activity log. Count
false episodes only after confirming the workload was benign. For a
complete run of at least 24 hours, use the following calculation in Python.
The function accepts the reviewed count, which can differ from the total.

```python
import json
from pathlib import Path
from kuyebiko.application.exposure import reviewed_rate

report = json.loads(Path("observation.json").read_text(encoding="utf-8-sig"))
false_episodes = int(input("Independently reviewed false episodes? "))
print(reviewed_rate(report, false_episodes))
```

The unit is false High or Critical episodes per monitored endpoint-day
for this folder scope. A short native watcher test verifies collection.
No representative endpoint-day rate has been established. Independent
validation still needs previously unseen labeled activity.
