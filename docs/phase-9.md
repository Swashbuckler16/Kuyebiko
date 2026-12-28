# Phase 9 · Agent operation and integrity

## Start and stop

Use a standard Windows account. Keep the repository, virtual environment
and trusted inventory outside watched folders. Run from a trusted checkout
with Kuyebiko installed. Set the same database path in both terminals.

```powershell
$env:KUYEBIKO_DATABASE_PATH = "$env:LOCALAPPDATA\Kuyebiko\history.db"
kuyebiko integrity verify .\integrity-manifest.json
kuyebiko monitor "C:\YourFolder" --recursive --agent .\integrity-manifest.json
```

The second command starts an independent, visible user process and enables
incident storage. Leave its terminal open. There is no Windows service
installation, automatic startup, elevation or restart. From another terminal
or an investigation client, run the following commands as needed.

```powershell
$env:KUYEBIKO_DATABASE_PATH = "$env:LOCALAPPDATA\Kuyebiko\history.db"
kuyebiko agent status
kuyebiko agent history
kuyebiko integrity history
kuyebiko agent stop
kuyebiko agent status
```

Closing an investigation client leaves collection running. Stop requests
are asynchronous. Wait for `stopped` before maintenance. Ctrl+C in the host
also drains work. A file lock allows one agent per resolved database path.
Plain `monitor` and `monitor --persist` remain standalone modes without agent
controls. Avoid multiple collectors for the same roots.

## Operational signals

A separate `.agent.db` beside the incident file stores session state, stop
requests and 1,000 recent transitions. History returns the latest 100.
Heartbeat timestamps are UTC Unix seconds. The running host updates about
once a second. More than ten seconds without a heartbeat or a clock reversal
reports stale. An idle folder alone is healthy. A queued backlog without
processing progress for over ten seconds reports a possible stall.

Inspect watcher counts, processing progress, last observation, storage
errors, optional feed health, gaps and subscription retry counts. Source
poll timestamps are monotonic nanoseconds within the host. Storage loss
remains flagged for the session. A resumed heartbeat or subscription can
restore health while the earlier gap remains in history. Starting after an
unclean exit records a gap from the prior heartbeat. Failures after acquiring
the control database record their exception class. Earlier failures, including
denied directory access and invalid settings, can only report to the console.
Absent, stale, degraded or failed status returns a nonzero exit code. A
deliberately stopped host reports stopped. Check for healthy explicitly.

## Trust boundaries

| Failure or change | Observable result and limits |
| --- | --- |
| Missing, extra or edited package files | Startup and roughly minute-by-minute checks fail the host. A mismatch stops collection. Review before restarting. |
| Lost watcher, source interruption or blocked worker | Health and gap records aid investigation. Activity during a gap cannot be reconstructed. |
| Interrupted incident write | SQLite rolls back the transaction including its checkpoint. In-memory queued observations can be lost. |
| Edited or missing incident rows or damaged chain | Initialization, repository transactions and periodic writer checks reject mismatches. A running writer reports degradation. Preserve the files for review. |
| Compromised account, settings, runtime or verifier | An attacker with write access can redirect storage, alter controls, stop monitoring, replace the manifest or rebuild history. No administrator or kernel resistance is claimed. |

### Package inventory

The version 1 manifest covers the installed Kuyebiko package's Python files
and any package-local EXE, DLL and PYD files using SHA-256. Python CRLF
line endings normalize to LF. Binary files are hashed as bytes. Links and
junctions in the package are rejected. The agent also compares the manifest
bytes with the initial session copy. The interpreter, dependencies, bytecode,
configuration, external launchers and future release installers are outside
this scope. Python imports occur before verification. The manifest is unsigned.
Acquire it through an independently trusted release channel. Matching a
locally edited inventory cannot establish authenticity.

For reviewed source changes, generate the inventory on a trusted build
machine and review the changed paths before committing. From the repo root
with the editable install, use

```powershell
python -c "import json,pathlib; from kuyebiko.integrity.manifest import inventory; pathlib.Path('integrity-manifest.json').write_text(json.dumps(inventory(),indent=2)+'\n',encoding='utf8')"
```

### Incident checkpoints

Schema 2 adds `checkpoints`. The migration accepts the existing retained
state as its first baseline. Review and back up older databases before
migration. No earlier authenticity can be inferred. The standalone
`integrity history` command checks an existing version 2 ledger without
creating a baseline. It returns the checkpoint count and head digest.

The state hash streams the six Phase 8 tables in fixed order, sorted by
primary key. Table names and row arrays use compact UTF-8 JSON with LF
record delimiters and schema column order. The chain hashes a domain tag,
sequence, UTC timestamp, previous digest and retained-state digest. The
first parent is 64 zeros. A changed state and its checkpoint commit in the
same transaction. Cleanup also advances the chain without preserving a
second copy of expired paths. Unchanged retries add no checkpoint.

Verification scans retained records and the chain. Writes also scan the
resulting state. Time grows with retained history and may cause queue
pressure. Benchmark realistic volumes before deployment. Checkpoints
currently accumulate. The database stores its own unkeyed chain. Coordinated
rollback, whole-file replacement and deliberate recomputation can succeed.
Schema definitions, host controls and settings are outside the chain.
There is no external anchor or signing key.

## Local protection and recovery

Use a private local directory with modify access limited to the intended
operator and trusted system administrators. Review inherited permissions
on the directory, SQLite sidecars, lock file, manifests and backups.
Anyone with write access to the control database can request a stop.
Avoid shared or synced paths. Protect environment variables and the
working directory's optional `.env` file. Retention accepts 1–36,500 days.
No code changes ACLs or installs accounts.

Stop the host before copying the database and sidecars together. Preserve
suspect originals, verify a disposable copy and compare with trusted backups.
Restore only after review. Never regenerate a baseline just to clear an
alert. See [Phase 8](phase-8.md) for retention and sensitive metadata.

Run `python -m pytest tests/integration/test_agent_integrity.py` for the
Windows host/client drill, heartbeat faults, manifest changes, migration,
altered copies and checkpoint rollback. Tests use simulated access denial
and a read-only SQLite connection. Windows cross-account isolation still
requires a separate controlled deployment test.
