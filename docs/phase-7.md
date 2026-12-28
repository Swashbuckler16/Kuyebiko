# Phase 7 decision record · model 7.0.0

> Historical policy 7.0.0, available at commit `0a7395f`. See the [current calibration report](phase-12-5-1.md) for policy 12.5.1.

Use `DetectionResult.risk` and the CLI's matching JSON object for triage.
The integer score measures weighted activity. Severity accounts for the
quality and independence of the evidence. Confidence describes support
for that activity. None of these predicts the probability of ransomware.

## Policy

Each eligible signal earns its full weight when triggered with supporting
event IDs and zero otherwise. Divide points by eligible weight, multiply
by 100 and round halves up. An empty window or zero eligible weight gives
null score and severity with insufficient confidence. Preserve the
evaluation errors and source health alongside the decision.

| Signal | Weight | Applicability |
| --- | ---: | --- |
| Burst writes | 20 | Filesystem |
| Rename ratio | 10 | Renames |
| Delete ratio | 5 | Deletes |
| Directory traversal | 15 | Filesystem |
| Extension convergence | 10 | Renames |
| In-place transformation | 10 | Modifications |
| Low and slow | 15 | At least one horizon of 15 seconds or more |
| Data destruction | 5 | Deletes |
| Recovery inhibition | 5 | Filesystem with optional process context |
| Indicator removal | 3 | Filesystem with optional log context |
| Discovery | 2 | File read telemetry |

A trigger establishes applicability across horizons. All rows require
healthy filesystem metadata. Exclude disabled, absent, failed, unevaluated,
inapplicable or capability-limited signals and mismatched families.
Keep every policy row with its reason, weight, threshold and observation
when available. Unversioned custom signals cannot add points.

Compared with the PRD, the policy splits rename and delete points,
and reallocates unimplemented entropy, canary and independent process
points to observable destruction, recovery, indicator removal and
discovery. Process identity alone contributes nothing. This avoids
counting the same recovery command again as a process signal.

| Highest passing severity | Score floor | Independent families | Minimum policy coverage |
| --- | ---: | ---: | ---: |
| Informational | 0 | 0 | 0% |
| Low | 20 | 0 | 0% |
| Medium | 40 | 2 | 50% |
| High | 60 | 3 | 75% |
| Critical | 80 | 4 | 90% |

High and Critical also require a primary indicator from the signal
relationship registry. Combine IDs within a family. Visit smaller sets
first, breaking ties by family name. A family earns one vote if at least
20% of its IDs are new relative to accepted families. Store the first
new ID in lexical order as its witness. This deterministic heuristic
limits duplicate votes and cannot establish causal independence.

- Telemetry coverage counts healthy capabilities out of four. Default
  metadata monitoring has 25% coverage.
- Policy coverage divides eligible weight by all applicable weight,
  including missing and disabled rows.
- Evidence completeness measures the share of eligible triggers with
  event IDs, or zero without triggers.
- Confidence uses 0, 0.40, 0.70, 0.85 or 0.95 for zero through four or more
  votes, multiplied by completeness. Loss, degradation, evaluation errors,
  family mismatches or missing trigger evidence cap confidence at 0.35
  and severity at Low. High confidence requires 0.80 and 75% policy
  coverage. Moderate requires 0.60 and 50%. Remaining supported decisions
  have Low confidence. No votes means insufficient confidence.

The outer outcome and legacy correlation metrics remain for compatibility.
Use the nested decision for display and retain the entire evaluation for
audit. `incident_candidate()` projects supported results to a
`SecurityIncident` with separate score, severity, confidence, model version
and evaluation ID. It opens no incident and writes no database records.

## Notification review

The standalone review function requires an explicit approver, reason,
review time, exact root and relative file, confirmed attribution and a
verified matching SHA-256. Approvals expire within 30 days. Revocation,
unknown identity and scope mismatches preserve delivery. Each review
returns an audit record linking the rule and evaluation. Live suppression
remains disabled pending verified identity and durable audit storage.
Detection history and scores are unaffected.

## Synthetic validation

Run `python -m pytest tests/integration/test_risk_policy.py tests/integration/test_risk_validation.py`.
Development used the 18 Phase 5 examples plus seed 17 for reachability.
The latter reached High at 64 and Critical at 80 with metadata alone.
The separate validation generator uses seed 7027. The original unsigned
rename case was retained and a signed control added after inspecting
provenance. No policy thresholds changed for these cases.

| Workload | Label | Score | Severity |
| --- | --- | ---: | --- |
| Bulk import | Benign | 60 | Low |
| Sparse edits | Benign | 0 | Informational |
| Cleanup | Benign | 29 | Low |
| Purge | Suspicious | 37 | Low |
| Rewrite | Suspicious | 66 | Low |
| Mixed, unverified renames | Suspicious | 41 | Medium |
| Mixed, signed renames | Suspicious | 61 | High |

At High or above the seven cases yield one true positive, three true
negatives, zero false positives and three false negatives. Purge and
rewrite each had one independent family. Unverified renames received
no rename or convergence points. At Medium or above the unverified case
also alerts. These small synthetic regressions cannot estimate endpoint
accuracy. Use fresh independent workloads for future calibration changes
and reserve a separate benchmark for Phase 12.
