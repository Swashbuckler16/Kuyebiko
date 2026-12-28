"""Controlled Phase 9 drills. All writes are scoped to temporary directories."""

import asyncio
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest
from tests.integration.test_incident_store import sample
from tests.unit.test_database import create_test_database

from kuyebiko.application import agent
from kuyebiko.integrity.ledger import IntegrityError, verify
from kuyebiko.integrity.manifest import ManifestMismatch, check, inventory
from kuyebiko.storage.incidents import IncidentStore


@pytest.fixture
def manifest(tmp_path):
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(inventory()), encoding="utf8")
    return path


def test_file_inventory(tmp_path):
    root = tmp_path / "package"
    root.mkdir()
    source = root / "app.py"
    source.write_bytes(b"line\r\n")
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(inventory(root)))
    source.write_bytes(b"line\n")
    check(path, root)
    source.write_bytes(b"other")
    with pytest.raises(ManifestMismatch):
        check(path, root)
    (root / "added.dll").write_bytes(b"fixture")
    source.unlink()
    with pytest.raises(ManifestMismatch, match="added.dll"):
        check(path, root)
    path.write_text("{}")
    with pytest.raises(ValueError):
        check(path, root)


def test_agent_health_recovery_and_stop(tmp_path, manifest, monkeypatch):
    db = tmp_path / "test.db"
    assert agent.control(db, "status")["state"] == "absent"
    clock = 1
    monkeypatch.setattr(agent, "time", SimpleNamespace(monotonic=lambda: clock))
    sink = SimpleNamespace(failures=0, error=None, dropped=0, last_error=None)
    snapshot = SimpleNamespace(
        total_processed=0,
        current_queue_depth=2,
        active_watchers=1,
        registered_watchers=1,
        health="healthy",
    )
    sources = {"files": {"health": "unavailable", "gaps": 1, "retries": 0}}
    with agent.host(db, manifest) as host:
        with pytest.raises(OSError), agent.host(db, manifest):
            pytest.fail("Duplicate host")
        assert not host.tick(snapshot, sources, sink)
        assert agent.control(db, "status")["state"] == "degraded"
        assert agent.status(host.conn, agent.now() + 11)["state"] == "stale"
        clock += 12
        sources["files"].update(health="healthy", retries=1)
        host.tick(snapshot, sources, sink)
        assert "worker_stalled" in agent.control(db, "status")["details"]["reason"]
        clock += 1
        snapshot.total_processed = 1
        host.tick(snapshot, sources, sink)
        state = agent.control(db, "history")
        assert state["state"] == "healthy" and state["details"]["last_observation"]
        assert "heartbeat_gap" in {row["reason"] for row in state["history"]}
        assert agent.control(db, "stop")["stop_requested"]
        clock += 1
        assert host.tick(snapshot, sources, sink)
    assert agent.control(db, "status")["state"] == "stopped"


def test_failed_start_access_denial_and_unclean_session(
    tmp_path, manifest, monkeypatch
):
    db = tmp_path / "case.db"
    with pytest.raises(FileNotFoundError), agent.host(db, tmp_path / "missing"):
        pytest.fail("Missing inventory")
    assert agent.control(db, "status")["state"] == "failed"
    with closing(sqlite3.connect(agent.location(db))) as conn, conn:
        conn.execute("UPDATE host SET state='healthy',checked=0")
    with agent.host(db, manifest):
        assert any(
            h["reason"] == "unclean_exit"
            for h in agent.control(db, "history")["history"]
        )

    def denied(*args):
        raise PermissionError("test access denied")

    monkeypatch.setattr(agent, "check", denied)
    with pytest.raises(PermissionError), agent.host(db, manifest):
        pytest.fail("Permission ignored")
    assert agent.control(db, "status")["details"]["reason"] == "PermissionError"


@pytest.fixture
def history(tmp_path):
    db = create_test_database(tmp_path)

    async def setup():
        try:
            await db.initialize()
            store = IncidentStore(db)
            res, ctx = sample()
            key = await store.record(res, ctx)
            await store.record(res, ctx)
            await store.change(key, "analyst", note="original")
            async with store.transaction() as conn:
                assert (await verify(conn))[0] == 3
        finally:
            await db.close()

    asyncio.run(setup())
    return db.database_path


@pytest.mark.parametrize(
    "query",
    [
        "UPDATE audit SET note='altered'",
        "UPDATE incidents SET status='resolved'",
        "UPDATE evaluations SET decision='{}'",
        "UPDATE evidence SET payload=NULL",
        "DELETE FROM links",
        "DELETE FROM checkpoints WHERE seq=2",
        "DELETE FROM checkpoints WHERE seq=3",
        "UPDATE checkpoints SET previous='wrong' WHERE seq=2",
    ],
)
def test_changed_copy_rejected(tmp_path, history, query):
    db = create_test_database(tmp_path / "copy")
    shutil.copyfile(history, db.database_path)
    with closing(sqlite3.connect(db.database_path)) as conn, conn:
        conn.execute(query)

    async def exercise():
        try:
            with pytest.raises(IntegrityError):
                await db.initialize()
            with pytest.raises(IntegrityError):
                await IncidentStore(db).record(*sample())
        finally:
            await db.close()

    asyncio.run(exercise())


def test_existing_v1_migrates_and_checkpoint_failure_rolls_back(tmp_path, history):
    with closing(sqlite3.connect(history)) as conn, conn:
        conn.execute("DROP TABLE checkpoints")
        conn.execute("PRAGMA user_version=1")

    async def exercise():
        db = create_test_database(tmp_path)
        try:
            await db.initialize()
            store = IncidentStore(db)
            key = (await store.list_incidents())[0]["id"]
            async with db.engine.begin() as conn:
                await conn.exec_driver_sql("""CREATE TRIGGER fault
                    BEFORE INSERT ON checkpoints
                    BEGIN SELECT RAISE(ABORT,'checkpoint failure'); END""")
            from sqlalchemy.exc import IntegrityError as ConstraintError

            with pytest.raises(ConstraintError, match="checkpoint failure"):
                await store.change(key, "owner", note="must rollback")
            assert (await store.timeline(key))["audit"][-1]["note"] == "original"
            async with store.transaction() as conn:
                assert (await verify(conn))[0] == 1
        finally:
            await db.close()

    asyncio.run(exercise())


@pytest.mark.skipif(sys.platform != "win32", reason="Windows host")
def test_separate_host_and_client(tmp_path, manifest):
    folder = tmp_path / "watch"
    folder.mkdir()
    db = tmp_path / "history.db"
    env = os.environ | {
        "KUYEBIKO_DATABASE_PATH": str(db),
        "PYTHONPATH": str(Path("src").resolve()),
    }
    cli = [sys.executable, "-m", "kuyebiko.main"]

    def client(*args):
        return json.loads(subprocess.check_output([*cli, *args], env=env, timeout=20))

    with subprocess.Popen(
        [*cli, "monitor", str(folder), "--agent", str(manifest)],
        env=env,
        stdout=subprocess.DEVNULL,
    ) as proc:
        try:
            end = time.monotonic() + 20
            while time.monotonic() < end and proc.poll() is None:
                time.sleep(0.1)
                if agent.control(db, "status")["state"] == "healthy":
                    break
            assert client("agent", "status")["state"] == "healthy"
            assert proc.poll() is None
            assert client("agent", "stop")["stop_requested"]
            assert proc.wait(timeout=15) == 0
        finally:
            if proc.poll() is None:
                agent.control(db, "stop")
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
    assert client("agent", "history")["state"] == "stopped"
    assert client("integrity", "history")["checkpoints"] >= 1
    assert client("integrity", "verify", str(manifest))["manifest"] == "verified"


def test_read_only_connection_cannot_modify_history(history):
    with closing(sqlite3.connect(history.as_uri() + "?mode=ro", uri=True)) as conn:
        assert conn.execute("SELECT count(*) FROM audit").fetchone() == (2,)
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            conn.execute("UPDATE audit SET note='forbidden'")


def test_changed_manifest_fails_running_host(tmp_path, manifest):
    db = tmp_path / "case.db"
    with pytest.raises(ManifestMismatch), agent.host(db, manifest) as host:
        manifest.write_text("{}")
        host.tick(None, {}, None)
    assert agent.control(db, "status")["details"]["reason"] == "ManifestMismatch"


def test_repository_inventory():
    check(Path(__file__).resolve().parents[2] / "integrity-manifest.json")
