"""Run the installed application benchmark from a source checkout."""

import json

from kuyebiko.application.benchmark import benchmark

if __name__ == "__main__":
    for roots in (1, 4):
        print(json.dumps(benchmark(10000, roots), indent=2))
