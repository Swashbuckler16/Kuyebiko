# Kuyebiko - Ransomware Behavior Detection

Kuyebiko is an experimental, local Windows filesystem monitor. It reports
patterns of activity in folders you choose and explains which signals fired.
The foreground monitor uses metadata only. It cannot confirm infection,
prevent modifications, or restore files.

## Run on Windows 11

Use Python 3.12 or newer. From a checkout in PowerShell, run

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv\Scripts\kuyebiko.exe benchmark --events 10000 --roots 4
.venv\Scripts\kuyebiko.exe monitor "C:\YourFolder" --recursive
```

Replace the example path with an existing folder. Recursion is opt-in.
In memory, paths are assigned root-1, root-2 and so on in command order.
Add `--persist` to store incidents with stable folder identifiers. Keep the
database outside monitored folders. Run `kuyebiko incidents list` to review
saved cases. See [Phase 8 operations and privacy](docs/phase-8.md) for
retention, investigation and redacted export.
Press Ctrl+C to drain the queue and stop. The console prints JSON health
changes and evaluations. Output may include local filenames in explanations.
The benchmark generates synthetic notifications in memory.

## Try the simulator

Run `.venv\Scripts\kuyebiko.exe simulate mixed --seed 17` or choose
**Simulator** in the desktop sidebar. It replays synthetic metadata in
memory without touching monitored files or adding incidents. Compare
`sustained` and `gap` to see how a monitoring gap changes severity.
See [the five scenarios and expected results](docs/phase-11.md).

## Desktop dashboard

Install the optional Windows client and open it from the repository root.

```powershell
.venv\Scripts\python.exe -m pip install -e ".[desktop]"
$env:KUYEBIKO_DATABASE_PATH = "$env:LOCALAPPDATA\Kuyebiko\history.db"
.venv\Scripts\kuyebiko.exe desktop
```

Use **Folders** to select a directory, check access and confirm monitoring.
Closing the client leaves the agent running. Use **Stop agent** to end the
session. See [desktop setup and investigation](docs/phase-10.md) for
privacy, configuration, filters and keyboard controls.

## Benchmarking and validation

Run `kuyebiko validate` for the 75 calibration cases or add `--holdout`
for 70 additional synthetic cases. Use `--performance` for local pipeline,
backlog and incident commit measurements with disposable fixtures.

[Policy 12.5.1](docs/phase-12-5-1.md) requires three independent evidence
families for High. On the two synthetic regression sets, 25 of 45 positive
traces reached High or Critical. The other 20 opened Medium review cases.
Six of 70 benign examples and five ambiguous bulk edits also reached Medium.
None reached High. Real-world false-alert rates are still unknown.

Run `kuyebiko observe "C:\YourTestFolder" --seconds 86400` for a supervised
recursive measurement. It reports counts and UTC alert times. Choose a
known benign workload and keep the output outside the observed directory.
See the [measurement protocol](docs/phase-12-5-1.md#live-measurement).

## Current scope

[Phase 9 agent operation and integrity](docs/phase-9.md) adds an independent
user-mode host. Run `kuyebiko monitor "C:\YourFolder" --agent integrity-manifest.json`
from a trusted checkout to enable persistent monitoring. Use
`kuyebiko agent status` and `kuyebiko agent stop` in another terminal.
The host checks package hashes and records heartbeat gaps. Persistent
incident history uses transactional checkpoints. Back up existing databases
before the automatic schema 2 migration.

[Phase 7 risk scoring and validation](docs/phase-7.md) adds a versioned
`risk` object to each evaluation. Use its gated severity for triage. For
example, a synthetic bulk import scored 60 but stayed Low because the
signals shared the same evidence. Confidence is a heuristic. The small
synthetic validation set still shows missed detections.

Phase 6 adds optional, read-only Windows event subscriptions. The default
monitor uses filesystem metadata alone and registers 11 evaluators. Enable
only the sources you want on the `monitor` command.

| Option | New evidence |
| --- | --- |
| `--sysmon-files` | Correlate file creates and deletes with Sysmon PID, process GUID and image name |
| `--recovery-context` | Inspect selected Sysmon process command lines in memory for recovery interference |
| `--log-context` | Report Security and System log-clear events at host scope |

These options require existing channel access. Missing sources are reported
individually. The monitor never installs Sysmon or changes auditing. Host
observations and file attribution are separate from scoring, so root signal
coverage remains 0.25. Live discovery remains unavailable.
See [Phase 6 permissions, data handling and validation](docs/phase-6.md).

The [validation report](docs/phase-5-validation-report.md) covers both
decision thresholds. Five of ten benign fixtures produced intermediate
observations. Three of eight suspicious fixtures reached detection. These
development fixtures cannot establish real-world accuracy.

## Architecture

```mermaid
flowchart LR
    W[Windows watcher] --> Q[Bounded queue]
    R[Isolated replay] --> Q
    Q --> N[Normalize and deduplicate]
    N --> H[10 / 60 / 300 second windows]
    H --> D[Signal evaluation and evidence correlation]
    D --> J[JSON console]
    S[Optional Sysmon file events] --> D
    L[Optional host observations] --> J
```

Each run uses one input mode. See the [processing design](docs/event-processing-architecture.md),
[detection architecture](docs/detection-architecture.md), [threat model](docs/threat-model.md),
and [Phase 5.9 engineering notes](docs/phase-5-progress-report.md).

## Verification

```powershell
.venv\Scripts\python.exe -m pytest -q --cov=kuyebiko
.venv\Scripts\python.exe -m ruff check .
.venv\Scripts\python.exe -m ruff format --check .
```

Windows CI runs on Python 3.12, 3.13 and 3.14. The native tests exercise
temporary directories. See the [benchmark methodology](docs/benchmark-methodology.md)
for planned release objectives.

## Engineering roadmap

| Phase | Scope |
| --- | --- |
| 1-5.9 | Foundation, native monitoring, processing, behavioral signals and remediation |
| 6 | Trusted process attribution and recovery telemetry |
| 7 | Risk scoring and confidence calibration |
| 8 | Incident management and persistence |
| 9 | Independent user-mode agent, heartbeat and integrity checks |
| 10 | Desktop investigation interface |
| 11 | In-memory metadata simulator and desktop replay |
| 12 | Held-out benchmarks |
| 13 | Integration, reliability and security verification |
| 14 | Packaging and release |

## Author, Code Owner & License

- **Code Owner & Primary Contributor:** **Atharva Ghag** ([@Swashbuckler16](https://github.com/Swashbuckler16)) <`atharva.vinod.ghag@gmail.com`>
- **License:** Distributed under the **GNU General Public License v3.0 (GNU GPL v3.0)**. See the [`LICENSE`](LICENSE) and [`AUTHORS.md`](AUTHORS.md) files for complete terms and attribution details.

---

## Disclaimer & Safety Notice

> **Disclaimer:** Kuyebiko is an experimental, defensive behavioural monitoring tool. It is **not** antivirus software, does **not** guarantee prevention of ransomware infections, and **cannot** decrypt or restore files once modified. Always maintain active endpoint protection (e.g., Microsoft Defender) and verified offline backups.
