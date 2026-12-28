# Phase 10 · Windows desktop dashboard

The optional PySide6 Essentials client uses the existing local agent and
incident repository. Install from a trusted checkout with Python 3.12 or
newer. Keep the checkout and its inventory outside monitored folders.

```powershell
.venv\Scripts\python.exe -m pip install -e ".[desktop]"
$env:KUYEBIKO_DATABASE_PATH = "$env:LOCALAPPDATA\Kuyebiko\history.db"
.venv\Scripts\kuyebiko.exe desktop
```

Use the same database setting for the CLI and desktop. Launch from the
repository root so the agent can verify `integrity-manifest.json`.
Existing schema 1 installations should back up their files and run
`kuyebiko incidents list` once to migrate before opening the client.
See [agent trust assumptions](phase-9.md) and [storage privacy](phase-8.md).

## First session

1. Open **Folders**, choose **Add folder** and select a directory you
   have permission to monitor. Review recursion and select **Check access**.
   Overlapping active folders and folders containing the database are rejected.
2. Review **Settings** before starting. The three optional Windows adapters
   use existing permissions. The default session observes filesystem metadata.
   Confirm retention periods before applying them to existing history.
3. Select **Start agent** and review the consent prompt. This saves setup
   locally and starts an independent process. No sign-in or automatic
   startup is configured. A running agent continues after the window closes.
4. Check **Agent health** for the latest heartbeat, watcher count, active
   folder identifiers, source errors, retries and gaps. Use **Stop agent**
   in Folders to stop all roots. Wait for Stopped before applying edits.
   Pause, resume, remove, recursion and source changes configure the next
   session. Restarting creates a monitoring gap. Removing a folder leaves
   existing incident history intact.

Setup includes absolute paths in a local unencrypted `.desktop.json` file
beside the database. Protect both with private directory permissions.
CLI agents started independently may have different settings. Compare
their active root identifiers with the saved setup. A stale session may
be restarted only if the previous host has released its lock. Use
`kuyebiko agent status` and `kuyebiko agent stop` if the GUI is unavailable.

## Read the dashboard

The overview counts unresolved cases, active watchers and stored gap
windows. Event rate is the change in processed events divided by elapsed
heartbeat seconds. The plot shows up to 24 recent samples, with an adaptive
vertical scale. Reconnects clear old samples. A dash indicates unavailable
data. An empty incident list cannot establish that no harmful activity occurred.

Status polls every 2.5 seconds and overview data refreshes every 15 seconds.
An optional window alert signals a change in the latest case while the
client is open. It does not send external notifications. Live suppression
remains disabled. Use Refresh for an updated incident search or detail view.
One worker serializes local requests with up to eight outstanding jobs.
Large histories can delay responses because the ledger is verified on reads.

Filter cases by latest severity, confidence, minimum telemetry coverage,
state, root or last-seen time. The selector offers up to 500 stored root IDs.
Select Apply filters before paging. Results show 30 cases per page.
Double-click a case or press Enter to inspect classifier outcomes, points,
thresholds, quality, linked file operations, process attribution and history.
Each tab pages independently using the same 50-row offset. Dates use local
time. Record a reviewer label and a note or status change. Reviewer labels
are self-reported. Closing a case does not suppress future detections.

## Accessibility and verification

Tab and Shift+Tab move focus. Ctrl+1 through Ctrl+6 select sections including the [simulator](phase-11.md), F5
refreshes and Alt+Left returns from a review. Labels accompany chart values
and severity colors. The minimum window size is 1080 × 710 logical pixels.

Run `python -m pytest tests/integration/test_desktop.py` with the desktop and
dev extras installed. Windows tests use hidden Qt windows, synthetic history,
temporary folders and a separate monitored process. Before a desktop release,
have a novice start and stop a disposable folder session and explain the
empty state. Have an investigator filter a case, identify a missing source
and record a review. Check screen reader output and high DPI layouts with
those users. Packaging and redistribution of Qt dependencies remain release
work.
