"""Local foreground monitor. Only explicitly selected roots are observed."""

import argparse
import json
import time
from pathlib import Path

from kuyebiko.application.runtime import Runtime
from kuyebiko.collectors.models import MonitoredRoot


def main():
    parser = argparse.ArgumentParser(prog="kuyebiko")
    commands = parser.add_subparsers(dest="command", required=True)
    monitor = commands.add_parser(
        "monitor", help="Observe selected folders until Ctrl+C"
    )
    monitor.add_argument("folders", nargs="+", type=Path)
    monitor.add_argument("--recursive", action="store_true")
    bench = commands.add_parser("benchmark", help="Replay synthetic metadata only")
    bench.add_argument("--events", type=int, default=10000)
    bench.add_argument("--roots", type=int, default=1)
    args = parser.parse_args()
    if args.command == "benchmark":
        from kuyebiko.application.benchmark import benchmark

        print(json.dumps(benchmark(args.events, args.roots), indent=2))
        return
    runtime = Runtime()

    def emit(result):
        print(
            result.model_dump_json(
                include={
                    "root_id",
                    "outcome",
                    "is_telemetry_degraded",
                    "degradation_reasons",
                    "telemetry_coverage",
                    "triggered_signal_ids",
                    "total_events_evaluated",
                    "explanation",
                }
            ),
            flush=True,
        )

    runtime.engine.add_listener(emit)
    roots = [
        MonitoredRoot(
            root_id=f"root-{i}", path=p.resolve(strict=True), recursive=args.recursive
        )
        for i, p in enumerate(args.folders, 1)
    ]
    runtime.start(roots)
    previous = None
    try:
        while True:
            status = runtime.flush()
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


if __name__ == "__main__":
    main()
