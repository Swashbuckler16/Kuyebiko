"""Local foreground monitor. Only explicitly selected roots are observed."""

import argparse
import json
import time
from pathlib import Path

from kuyebiko.application.runtime import Runtime
from kuyebiko.collectors.models import MonitoredRoot
from kuyebiko.collectors.observations import Feed


def main():
    parser = argparse.ArgumentParser(prog="kuyebiko")
    commands = parser.add_subparsers(dest="command", required=True)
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
    bench = commands.add_parser("benchmark", help="Replay synthetic metadata only")
    bench.add_argument("--events", type=int, default=10000)
    bench.add_argument("--roots", type=int, default=1)
    args = parser.parse_args()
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
    runtime = Runtime(feeds=feeds)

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
            root_id=f"root-{i}", path=p.resolve(strict=True), recursive=args.recursive
        )
        for i, p in enumerate(args.folders, 1)
    ]
    runtime.start(roots)
    previous = None
    previous_sources = None
    try:
        while True:
            status = runtime.flush()
            sources = runtime.telemetry.snapshot()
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
