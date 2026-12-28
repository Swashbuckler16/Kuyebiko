"""Closed-world replay contract, cancellation and isolation tests."""

import json
import sys
from threading import Event

import pytest

from kuyebiko.application.runtime import Runtime
from kuyebiko.application.simulator import LIMIT, ROOT, Simulation, fixture, simulate
from kuyebiko.main import main
from kuyebiko.processing.ingestion import EventIngestor
from kuyebiko.storage.database import Database


@pytest.mark.parametrize(
    "name,score,severity,events",
    [
        ("edits", 0, "informational", 6),
        ("import", 60, "low", 55),
        ("mixed", 64, "high", 62),
        ("sustained", 80, "critical", 82),
        ("gap", 80, "low", 82),
    ],
)
def test_replay_is_deterministic(name, score, severity, events):
    spec = Simulation(scenario=name)
    data = fixture(spec)
    assert data == fixture(spec)
    assert data.source == "simulator" and data.version == 1
    assert 0 < len(data.notifications) <= LIMIT
    assert all(n.root_id == ROOT for n in data.notifications)
    times = [n.monotonic_ns for n in data.notifications]
    assert all(b - a >= 10_000_000 for a, b in zip(times[:-1], times[1:], strict=True))
    r = simulate(spec)
    assert r == simulate(spec)
    assert r["status"] == "completed" and r["matches_expected"]
    assert r["processed"] == events and r["submitted"] == len(times)
    assert (r["score"], r["severity"]) == (score, severity)
    assert r["degraded"] == (name == "gap")
    assert r["coverage"] == 0.25 and r["source"] == "simulator"
    assert "wbcat" not in json.dumps(r)
    if name == "gap":
        assert r["confidence"] == "low" and "evidence quality" in r["summary"]


def test_seed_changes_layout():
    assert (
        simulate(Simulation(scenario="mixed", seed=0))["directories"]
        != simulate(Simulation(scenario="mixed", seed=1))["directories"]
    )


@pytest.mark.parametrize(
    "args",
    [
        {"scenario": "../outside"},
        {"scenario": "C:/Users"},
        {"scenario": "mixed", "root": "existing"},
        {"scenario": "mixed", "source": "windows_watcher"},
        {"scenario": "mixed", "notifications": []},
        {"scenario": "edits", "seed": -1},
        {"scenario": "mixed", "seed": 2147483648},
        {"scenario": "mixed", "seed": True},
    ],
)
def test_no_override_or_malformed_spec(args):
    with pytest.raises(ValueError):
        Simulation(**args)


def test_cli_no_live_services_or_disk(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)

    def unexpected(*args, **kwargs):
        pytest.fail("Live service called")

    monkeypatch.setattr(Database, "__init__", unexpected)
    from kuyebiko.processing.pipeline import EventPipeline

    monkeypatch.setattr(EventPipeline, "register_root", unexpected)
    monkeypatch.setattr(sys, "argv", ["kuyebiko", "simulate", "edits", "--seed", "42"])
    main()
    data = json.loads(capsys.readouterr().out)
    assert data["seed"] == 42 and data["source"] == "simulator"
    assert list(tmp_path.iterdir()) == []
    for args in [["--seed", "-1"], ["--root", str(tmp_path)], ["--persist"]]:
        monkeypatch.setattr(sys, "argv", ["kuyebiko", "simulate", "mixed", *args])
        with pytest.raises(SystemExit) as error:
            main()
        assert error.value.code == 2


@pytest.mark.parametrize("failure", ["cancel", "exception", "reject", "interrupt"])
def test_drain_on_partial_replay(monkeypatch, failure):
    token = Event()
    ingest = EventIngestor.ingest
    calls = []
    closed = []
    stop = Runtime.stop

    def wrapped(self, item):
        if len(calls) == 3:
            if failure == "exception":
                raise OSError("fixture failure")
            if failure == "interrupt":
                raise KeyboardInterrupt
            if failure == "reject":
                return "rejected"
            token.set()
        calls.append(item)
        return ingest(self, item)

    def finish(self):
        stats = stop(self)
        closed.append(not self.pipeline.is_running)
        return stats

    monkeypatch.setattr(EventIngestor, "ingest", wrapped)
    monkeypatch.setattr(Runtime, "stop", finish)
    spec = Simulation(scenario="sustained")
    if failure in ("exception", "reject"):
        with pytest.raises(OSError if failure == "exception" else RuntimeError):
            simulate(spec, token)
    else:
        report = simulate(spec, token)
        assert report["status"] == "cancelled" and "score" not in report
        assert report["submitted"] == len(calls) < 5
    assert closed == [True]
