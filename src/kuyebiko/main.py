"""Local foreground monitor. Only explicitly selected roots are observed."""

import argparse
import asyncio
import hashlib
import json
import time
from contextlib import nullcontext
from pathlib import Path

from kuyebiko.application.agent import control, host
from kuyebiko.application.runtime import Runtime
from kuyebiko.application.simulator import SCENARIOS, Simulation, simulate
from kuyebiko.collectors.models import MonitoredRoot
from kuyebiko.collectors.observations import Feed
from kuyebiko.core.config import get_settings
from kuyebiko.integrity.ledger import verify
from kuyebiko.integrity.manifest import check, inventory
from kuyebiko.models.incidents import IncidentStatus
from kuyebiko.storage.database import Database
from kuyebiko.storage.export import export_page
from kuyebiko.storage.incidents import IncidentStore
from kuyebiko.storage.writer import IncidentWriter


def main():
    parser = argparse.ArgumentParser(prog="kuyebiko")
    commands = parser.add_subparsers(dest="command", required=True)

    replay = commands.add_parser("simulate", help="Replay synthetic metadata in memory")
    replay.add_argument("scenario", choices=list(SCENARIOS))
    replay.add_argument("--seed", type=int, default=17)
    commands.add_parser("desktop", help="Open the local investigation dashboard")
    monitor = commands.add_parser(
        "monitor", help="Observe selected folders until Ctrl+C"
    )
    monitor.add_argument("folders", nargs="+", type=Path)
    monitor.add_argument("--recursive", action="store_true")
    monitor.add_argument(
        "--sysmon-files",
        action="store_true",
        help="Correlate new Sysmon file creation and deletion events",
    )
    monitor.add_argument(
        "--recovery-context",
        action="store_true",
        help="Inspect selected Sysmon recovery commands in memory",
    )
    monitor.add_argument(
        "--log-context",
        action="store_true",
        help="Observe new System and Security log-clear events",
    )
    observation = commands.add_parser(
        "observe",
        help="Measure live alert episodes on one supervised folder, recursively",
    )
    observation.add_argument("folder", type=Path)
    observation.add_argument("--seconds", required=True, type=int)
    validation = commands.add_parser(
        "validate", help="Score the Phase 12 calibration corpus"
    )
    validation.add_argument(
        "--holdout",
        action="store_true",
        help="Use the additional Phase 12.5 regression scenarios",
    )
    validation.add_argument(
        "--performance",
        action="store_true",
        help="Include timings, disposable SQLite and temporary documents",
    )
    bench = commands.add_parser("benchmark", help="Replay synthetic metadata only")
    bench.add_argument("--events", type=int, default=10000)
    bench.add_argument("--roots", type=int, default=1)
    monitor.add_argument(
        "--persist", action="store_true", help="Save local incident history"
    )
    monitor.add_argument(
        "--agent",
        type=Path,
        metavar="MANIFEST",
        help="Run a persistent independent host with a trusted manifest",
    )
    agent = commands.add_parser("agent")
    agent.add_argument("action", choices=["status", "history", "stop"])
    integrity = commands.add_parser("integrity")
    integrity.add_argument("action", choices=["inventory", "verify", "history"])
    integrity.add_argument("manifest", nargs="?", type=Path)
    incidents = commands.add_parser("incidents")
    incidents.add_argument(
        "action",
        choices=[
            "list",
            "gaps",
            "show",
            "export",
            "note",
            "acknowledge",
            "investigate",
            "resolve",
            "benign",
        ],
    )
    incidents.add_argument("id", nargs="?")
    incidents.add_argument("--actor")
    incidents.add_argument("--note", default="")
    incidents.add_argument("--include-paths", action="store_true")
    incidents.add_argument("--limit", type=int, default=100)
    incidents.add_argument("--offset", type=int, default=0)
    args = parser.parse_args()
    if args.command == "observe":
        from kuyebiko.application.exposure import observe_folder

        try:
            report = observe_folder(args.folder, args.seconds)
        except (ValueError, OSError) as exc:
            parser.error(str(exc))
        print(json.dumps(report, indent=2))
        if report["issues"]:
            raise SystemExit(1)
        return
    if args.command == "simulate":
        if not 0 <= args.seed <= 2147483647:
            parser.error("Seed must be between 0 and 2147483647")
        report = simulate(
            Simulation(scenario=args.scenario, seed=args.seed), paced=True
        )
        print(json.dumps(report, indent=2))
        if report["status"] == "cancelled":
            raise SystemExit(130)
        if not report["matches_expected"]:
            raise SystemExit(1)
        return
    if args.command == "desktop":
        try:
            from kuyebiko.desktop.window import launch
        except ModuleNotFoundError as exc:
            if exc.name != "PySide6":
                raise
            parser.error('Install desktop support with pip install -e ".[desktop]"')
        return launch()
    if args.command == "agent":
        path = get_settings().database_path.expanduser().resolve()
        output = control(path, args.action)
        print(json.dumps(output, indent=2))
        if output["state"] in {"absent", "stale", "failed", "degraded"}:
            raise SystemExit(1)
        return
    if args.command == "integrity":
        if (args.action == "verify") != bool(args.manifest):
            parser.error("Only verify requires a manifest")
        if args.action == "inventory":
            output = inventory()
        elif args.action == "verify":
            check(args.manifest)
            output = {"manifest": "verified"}
        else:
            output = asyncio.run(verify_history())
        print(json.dumps(output, indent=2))
        return
    if args.command == "incidents":
        if (args.action in {"list", "gaps"}) != (args.id is None):
            parser.error("Supply an incident ID for every action except list and gaps")
        if args.include_paths and args.action != "export":
            parser.error("--include-paths applies to export only")
        try:
            print(json.dumps(asyncio.run(investigate(args)), indent=2))
        except (ValueError, KeyError) as exc:
            parser.error(str(exc))
        return
    if args.command == "validate":
        from kuyebiko.application.validation import validate

        print(
            json.dumps(
                validate(args.performance, args.holdout), indent=2, allow_nan=False
            )
        )
        return
    if args.command == "benchmark":
        from kuyebiko.application.benchmark import benchmark

        print(json.dumps(benchmark(args.events, args.roots), indent=2))
        return
    feeds = set()
    if args.sysmon_files:
        feeds.add(Feed.FILES)
    if args.recovery_context:
        feeds.add(Feed.RECOVERY)
    if args.log_context:
        feeds.update((Feed.SYSTEM, Feed.SECURITY))
    paths = [p.resolve(strict=True) for p in args.folders]
    writer = nullcontext()
    service = nullcontext()
    if args.persist or args.agent:
        db = Database()
        if any(db.database_path.is_relative_to(p) for p in paths):
            parser.error("Store the incident database outside monitored folders")
        writer = IncidentWriter(IncidentStore(db))
        if args.agent:
            service = host(db.database_path, args.agent)
    with service as agent, writer as sink:
        monitor_roots(args, feeds, paths, sink, agent)


async def verify_history():
    db = Database()
    if not db.database_path.is_file():
        raise FileNotFoundError("Missing incident database")
    try:
        async with db.engine.connect() as conn:
            await conn.exec_driver_sql("BEGIN")
            if (await conn.exec_driver_sql("PRAGMA user_version")).scalar_one() != 2:
                raise RuntimeError("Initialize the incident schema before verification")
            count, head, _ = await verify(conn)
            return dict(checkpoints=count, head=head)
    finally:
        await db.close()


async def investigate(args):
    db = Database()
    store = IncidentStore(db)
    try:
        await db.initialize()
        if args.action == "gaps":
            return await store.gaps(args.limit, args.offset)
        if args.action == "list":
            return await store.list_incidents(args.limit, args.offset)
        if args.action in ("show", "export"):
            data = await store.timeline(args.id, args.limit, args.offset)
            if args.action == "export":
                return export_page(data, include_paths=args.include_paths)
            return data
        status = {
            "acknowledge": IncidentStatus.ACKNOWLEDGED,
            "investigate": IncidentStatus.INVESTIGATING,
            "resolve": IncidentStatus.RESOLVED,
            "benign": IncidentStatus.FALSE_POSITIVE,
            "note": None,
        }[args.action]
        await store.change(args.id, args.actor or "", status, args.note)
        return {"id": args.id, "action": args.action}
    finally:
        await db.close()


def monitor_roots(args, feeds, paths, sink, agent=None):
    runtime = Runtime(feeds=feeds)
    if sink:
        runtime.engine.add_evidence_listener(sink.submit)

    def emit(result):
        output = result.model_dump(
            mode="json",
            include={
                "root_id",
                "outcome",
                "risk",
                "evaluation_id",
                "is_telemetry_degraded",
                "degradation_reasons",
                "telemetry_coverage",
                "triggered_signal_ids",
                "total_events_evaluated",
                "explanation",
            },
        )
        output.update(
            {
                k: result.metadata[k]
                for k in (
                    "attribution_default",
                    "attributions",
                    "omitted_attributions",
                    "optional_sources",
                )
                if k in result.metadata
            }
        )
        print(json.dumps(output), flush=True)

    runtime.engine.add_listener(emit)
    roots = [
        MonitoredRoot(
            root_id=hashlib.sha256(str(p).encode()).hexdigest()
            if sink
            else f"root-{i}",
            path=p,
            recursive=args.recursive,
        )
        for i, p in enumerate(paths, 1)
    ]
    if agent:
        agent.root_ids = [root.root_id for root in roots]
    runtime.start(roots)
    previous = None
    previous_sources = None
    try:
        while True:
            status = runtime.flush()
            sources = runtime.telemetry.snapshot()
            if agent and agent.tick(status, sources, sink):
                break
            summary = {
                k: (s["health"], s["error"], s["gaps"], s["rejected"])
                for k, s in sources.items()
            }
            if summary != previous_sources and feeds:
                print(json.dumps({"optional_sources": sources}), flush=True)
                previous_sources = summary
            for observation in runtime.telemetry.drain_host():
                print(
                    json.dumps(
                        {
                            "scope": "host",
                            "observation": observation.model_dump(mode="json"),
                        }
                    ),
                    flush=True,
                )
            state = (
                status.health,
                status.known_application_dropped,
                status.kernel_overflow_count,
            )
            if state != previous:
                print(
                    status.model_dump_json(
                        include={
                            "health",
                            "active_watchers",
                            "known_application_dropped",
                            "kernel_overflow_count",
                            "degradation_reasons",
                        }
                    ),
                    flush=True,
                )
                previous = state
            time.sleep(0.25)
    except KeyboardInterrupt:
        pass
    finally:
        runtime.stop()
        for observation in runtime.telemetry.drain_host():
            print(
                json.dumps(
                    {
                        "scope": "host",
                        "observation": observation.model_dump(mode="json"),
                    }
                ),
                flush=True,
            )


if __name__ == "__main__":
    main()
