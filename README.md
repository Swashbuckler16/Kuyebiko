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
Multiple paths are assigned root-1, root-2 and so on in command order.
Press Ctrl+C to drain the queue and stop. The console prints JSON health
changes and evaluations. Output may include local filenames in explanations.
The benchmark generates synthetic notifications in memory.

## Current scope

Phase 5.9 connects the native watcher, bounded queue, normalizer and
multi-horizon detector. All 11 evaluators are registered. Filesystem metadata
is the only live source, so coverage normally reads 0.25 (one of four source
types). Process, event-log and discovery records are restricted to fixtures.
The monitor emits observations without persisting incidents.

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
| 9 | Windows service and integrity |
| 10 | Desktop investigation interface |
| 11 | Isolated simulator |
| 12 | Held-out benchmarks |
| 13 | Integration, reliability and security verification |
| 14 | Packaging and release |

## Author, Code Owner & License

- **Code Owner & Primary Contributor:** **Atharva Ghag** ([@Swashbuckler16](https://github.com/Swashbuckler16)) <`atharva.vinod.ghag@gmail.com`>
- **License:** Distributed under the **GNU General Public License v3.0 (GNU GPL v3.0)**. See the [`LICENSE`](LICENSE) and [`AUTHORS.md`](AUTHORS.md) files for complete terms and attribution details.

---

## Disclaimer & Safety Notice

> **Disclaimer:** Kuyebiko is an experimental, defensive behavioural monitoring tool. It is **not** antivirus software, does **not** guarantee prevention of ransomware infections, and **cannot** decrypt or restore files once modified. Always maintain active endpoint protection (e.g., Microsoft Defender) and verified offline backups.
