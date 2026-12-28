# Phase 11 · Safe behavior simulator

Use **Simulator** in the desktop sidebar (Ctrl+6), choose a scenario
and select **Run simulation**. No configured folders or running agent
are required. The agent status in the sidebar still describes the local
host. The synthetic report stays on the Simulator page, separate from
the overview, incident list and audit history.

For a reproducible comparison, run **Sustained activity** followed by
**Collection gap** with seed 17. Both earn 80 points on the normalized
scale. Evidence quality blocks escalation during the gap. The legacy
detector outcome can still say detection. Use gated severity for triage.

## Command line

Run from the checkout with the virtual environment active. The CLI has
no desktop dependency. It writes a single JSON report to standard output.

```powershell
kuyebiko simulate edits
kuyebiko simulate import
kuyebiko simulate mixed --seed 17
kuyebiko simulate sustained --seed 17
kuyebiko simulate gap --seed 17
```

| Scenario | Label | Raw notifications | Delivered events | Expected score and severity |
| --- | --- | ---: | ---: | --- |
| edits | Benign | 6 | 6 | 0 Informational |
| import | Benign | 55 | 55 | 60 Low |
| mixed | Suspicious | 102 | 62 | 64 High |
| sustained | Suspicious | 122 | 82 | 80 Critical |
| gap | Telemetry fault | 122 | 82 | 80 Low |

These are fixture version 1 expectations for model 7.0.0 and seed 17.
The import case shows why a large burst alone can stay Low. Each paired
rename contributes two notifications and one normalized event. The gap
case marks the final evaluation as degraded without dropping real data.
These examples demonstrate decision rules. They are unsuitable for
estimating real-world accuracy or throughput.

## Replay boundary

- Only a fixed scenario name and integer seed from 0 through 2147483647
  are accepted. No file import, target path, command, live adapter or
  persistence option exists. The simulator needs no filesystem sandbox,
  creates no test files and performs no filesystem cleanup.
- Generated records have a synthetic root, validated relative names,
  action codes, fixed UTC observations and a virtual monotonic clock.
  The seed controls directory distribution for multi-folder scenarios.
  The single-folder edits case is independent of the seed. Reports omit
  individual paths, process data and randomly generated internal event IDs.
- Each run owns a replay runtime with a bounded 160-notification queue.
  The CLI and desktop submit at most 40 notifications per wall-clock
  second. Virtual timestamps drive scoring. The worker normalizes,
  pairs, orders and deduplicates events before the final evaluation.
  No real file changes, recovery operations or log clearing take place.
- Cancel in the desktop or press Ctrl+C during CLI submission. The
  runtime drains submitted work and discards partial classifications.
  Closing the desktop requests cancellation without stopping a live agent.
  A completed CLI run returns zero for expected severity, one for mismatch
  and 130 for cancellation during submission. Invalid arguments return two.

Run `python -m pytest tests/integration/test_simulator.py tests/integration/test_desktop.py`
with the dev and desktop extras for regression checks. These exercise
repeatability, malformed requests, isolation, cancellation, interrupted
submission, queue rejection, failure handling and Windows UI reporting.
