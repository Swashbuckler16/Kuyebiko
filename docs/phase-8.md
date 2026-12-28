# Phase 8 · Local incident history

Monitoring stays in memory by default. To enable history, choose a private
local database outside every monitored folder. The default location is
`data/kuyebiko.db` relative to the working directory. Set the same path
for monitoring and investigation, including after a restart.

```powershell
$env:KUYEBIKO_DATABASE_PATH = "$env:LOCALAPPDATA\Kuyebiko\history.db"
kuyebiko monitor "C:\YourFolder" --recursive --persist
```

After pressing Ctrl+C, or in another terminal with the same database setting,
use the ID returned by the list command.

```powershell
kuyebiko incidents list
kuyebiko incidents gaps
$id = "replace-with-incident-id"
kuyebiko incidents show $id --limit 100 --offset 0
kuyebiko incidents acknowledge $id --actor analyst
kuyebiko incidents investigate $id --actor analyst
kuyebiko incidents note $id --actor analyst --note "Checking scheduled backup"
kuyebiko incidents export $id --limit 500
kuyebiko incidents resolve $id --actor analyst --note "Review complete"
```

## Investigation and state

- A supported Medium, High or Critical decision opens a case. Each subsequent
  window joins the most recent active case sharing the root, model version
  and at least one independent family within five minutes of its time range.
  The summary shows the latest decision. Review earlier evaluations for peaks.
- Cases may progress from open to acknowledged to investigating. Any active
  case can close through `resolve` or `benign` (false positive). Closed cases
  can receive notes. A new detection starts a new case. Marking benign
  does not suppress future activity. Actor labels are self-reported.
- Review the affected paths, timestamps and supporting signals against known
  work. Check gaps and source availability before drawing conclusions.
  Process correlations are tentative. Follow the organization's response
  process for unexplained activity and preserve relevant evidence.
- Persistent root identifiers are SHA-256 digests of resolved folder paths.
  Compare them to monitor output. Folder order is irrelevant. Renaming a
  root changes its identifier. Digests are pseudonyms and can be guessed.
- `show` is local and sensitive. It returns evaluations, overlapping gap
  windows, audit entries and one event per evaluation link. Each collection
  uses the same limit (1–500) and offset independently. Advance by the limit
  while `more` is true. Each page is a consistent snapshot. Stop monitoring
  for a stable multi-page review.

## Data handling

The database is ordinary unencrypted SQLite. Protect its directory, WAL,
backups and console output. Only referenced file metadata is retained,
including relative rename paths and optional per-evaluation process identity.
Host-only observations, raw command lines, rename signatures and file
contents are excluded. Avoid secrets in notes and shell arguments.

`export` prints a JSON page with schema version, model, signal points,
coverage, state changes and linked pseudonymous evidence references. It
omits root IDs, free text, actors and process details. Paths require
`--include-paths` and may reveal sensitive names. Review before sharing.
`partial` flags pagination, known gaps, missing or expired metadata and
evaluation limitations. No flag can certify that all activity was observed.

The writer runs cleanup at startup and hourly in batches of 1,000, repeating
sooner during a backlog. Set `KUYEBIKO_RAW_EVENT_RETENTION_DAYS` (14) and
`KUYEBIKO_INCIDENT_RETENTION_DAYS` (90) to positive integers. Raw expiry
clears path and attribution metadata while retaining timestamps, signal links
and an expired marker. Missing references are distinct from expired ones.
Closed cases expire after the last update. Standalone gap windows expire
after the same summary interval. Active cases stay available, so storage
has no fixed byte limit. Cleanup runs only while persistent monitoring is
active and does not securely erase SQLite pages.

## Schema and recovery

[Phase 9](phase-9.md) upgrades version 1 to schema 2 with incident checkpoints.
The original version 1 uses SQLAlchemy async connections with explicit SQLite transactions.
`PRAGMA user_version` 0 upgrades atomically. Initialization checks integrity
and foreign keys, and rejects unsupported versions or migration conflicts.
Stop monitoring and back up the database with its sidecars before upgrades.
Preserve damaged files for investigation. Never overwrite the only copy.

| Table | Purpose |
| --- | --- |
| roots | Stable scope references |
| incidents | UUID, root, model, family union, status and timestamps |
| evaluations | Unique evaluation ID, window, outcome, decision JSON with thresholds, contributions, gates and source health. Null incident denotes a gap or evaluation failure |
| evidence | Root and event ID, observed time, retention time and expirable metadata |
| links | Evaluation, event, supporting signals and optional attribution |
| audit | Ordered creation, state changes and notes |

Composite foreign keys enforce root isolation. Indexes support active case
lookup, evaluation history, reverse evidence lookup, audit ordering and
expiry. A write transaction serializes lookup and assembly. Retrying a
saved evaluation returns the same case. Deleting a closed case cascades
through its links and removes evidence after the last reference disappears.

The monitor queues up to 32 snapshots. SQLite waits up to three seconds
for locks on the writer thread. Ctrl+C drains accepted work. Failures and
queue overflow are logged and produce an unsuccessful shutdown. Record
failures require investigation and are not automatically replayed. Abrupt
termination can lose queued work. Storage failures may leave no database
record of the gap. Integrity checks cannot establish tamper resistance.

Run `python -m pytest tests/integration/test_incident_store.py` to reproduce
the disposable database, migration, restart, privacy, lifecycle, concurrency,
rollback, SQLite capacity, lock and corruption tests.
