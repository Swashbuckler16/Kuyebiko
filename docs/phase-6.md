# Phase 6 process attribution and recovery monitoring

The monitor opens no optional channel by default. Each switch authorizes
future local records only, using the current Windows account. Existing
channel permissions and Sysmon configuration determine what is visible.
No changes to privileges, audit policy, services, restore points or backups
are needed or performed by Kuyebiko.

| Switch | Channel and provider | Scope |
| --- | --- | --- |
| --sysmon-files | Microsoft-Windows-Sysmon/Operational, Microsoft-Windows-Sysmon, 11 and 26 | Selected roots, create and delete |
| --recovery-context | Same channel and provider, event 1 restricted to selected utility images | Host |
| --log-context | Microsoft-Windows-Eventlog, Security 1102 and System 104 | Host, separate subscriptions |

## Evidence and privacy

The native reader uses [future-only EvtSubscribe](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtsubscribe)
and zero-timeout pulls. The channel filter selects event types before rendering.
File events can include paths outside monitored directories transiently in XML.
Only unambiguous in-scope records enter the file cache. A root must match the
absolute Windows path and recursion policy. No file content is opened.

[Sysmon process GUIDs](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
identify a process instance across PID reuse. Each link includes the PID,
GUID, executable basename, source record ID and watcher event ID. No lookup
of a currently running PID is used, even after a process exits. This design
does not verify publisher signatures. Multiple matching records or watcher
events leave attribution unknown. An absent or degraded source yields
unavailable. A unique path, operation and root match within two seconds of
UTC time and ten seconds of receipt yields correlated. Confirmed is reserved
for future direct evidence. Writes, renames and directory reads cannot be
attributed by this adapter. Discovery stays unavailable.

The recovery switch permits transient inspection of command lines for
vssadmin, wbadmin, bcdedit and WMIC in the configured Windows system paths.
Only matching image and command patterns produce a possible interference
observation. Alternate paths, casing in the native query and missing events
can reduce visibility. The output contains no arguments. A match cannot
establish a command's success or the state of backups. Log-clear observations
are separate from recovery commands. Both use host scope and never enter a
root score. [Security 1102 schema](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102).

## Health and bounds

Source health is independent of the four root scoring capabilities. A healthy
subscription means polling succeeded. Windows may still filter out records.
A full batch, malformed input or capacity loss degrades that source. The CLI
reports errors and cumulative gaps. Error 5 indicates denied access and
15007 indicates a missing channel. Failed feeds retry after 30 seconds
without backfill. File links are invalidated on reader failure. Late records
can trigger fresh evaluations. Consumers should use evidence IDs to reconcile
updates. Each poll reads up to 128 records per feed and accepts timestamps
up to ten seconds old or one second ahead. A file poll older than two seconds
at evaluation is stale. Cache limits are 2,048 file records retained for up
to 12 seconds between polls, 128 host observations and 4,096 recent IDs.
Output includes at most 128 links and an omitted count. Channel record IDs
are local to a log generation and can be reused after a log reset.

## Verification

On Windows 11 with Python 3.14.4, 484 tests passed with 93% statement
coverage. Run `python -m pytest -q --cov=kuyebiko` from the development
environment. The tests cover malformed data, ambiguous and late records,
PID reuse, disabled sources, permission loss, recovery, redaction, native
handle cleanup and a temporary-directory watcher joined to fixture records.

The local System channel completed 25 future-only open/poll/close cycles
in 0.02 seconds. The process handle count was 139 before and after. Security
returned error 5 and Sysmon returned 15007. Positive Sysmon and log-clear
records were tested using fixtures. Live event delivery remains unverified.
No real log-clearing or recovery operations were executed.

For a live check on an already configured test machine, run the monitor
against a disposable folder with --sysmon-files. Create a new dummy text
file inside it. Inspect optional_sources and the correlated link when the
matching file-create event is available. Stop with Ctrl+C.
