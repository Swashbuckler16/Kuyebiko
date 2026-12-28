"""Phase 8 tests use disposable databases and in-memory metadata only."""

import asyncio
import json
import shutil
import sqlite3
import sys
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.exc import SQLAlchemyError
from tests.integration.test_risk_policy import END, scenario
from tests.unit.test_database import create_test_database

from kuyebiko.core.config import get_settings
from kuyebiko.main import main
from kuyebiko.models.incidents import IncidentStatus as Status
from kuyebiko.storage.export import export_page
from kuyebiko.storage.incidents import IncidentStore
from kuyebiko.storage.writer import IncidentWriter


def sample():
    engine = scenario(17, True)
    return engine.evaluate_root("r", END), engine.correlator.get_context("r", END)


def run(tmp_path, fn):
    async def exercise():
        db = create_test_database(tmp_path)
        try:
            await db.initialize()
            await fn(IncidentStore(db))
        finally:
            await db.close()

    asyncio.run(exercise())


def test_detector_restart_and_cli(tmp_path, monkeypatch, capsys):
    db = create_test_database(tmp_path)
    with IncidentWriter(IncidentStore(db)) as sink:
        engine = scenario(17, True)
        engine.add_evidence_listener(sink.submit)
        result = engine.evaluate_root("r", END)
        engine.set_root_telemetry_status("r", True, "gap", True)
        engine.evaluate_root("r", END)
    monkeypatch.setenv("KUYEBIKO_DATABASE_PATH", str(db.database_path))
    get_settings.cache_clear()

    def command(*args):
        monkeypatch.setattr(sys, "argv", ["kuyebiko", "incidents", *args])
        main()
        return json.loads(capsys.readouterr().out)

    try:
        (item,) = command("list")
        assert item["severity"] == "critical" and item["score"] == 80
        assert command("gaps")[0]["gaps"]
        key = item["id"]
        command("acknowledge", key, "--actor", "reviewer")
        command("note", key, "--actor", "reviewer", "--note", "secret")
        data = command("show", key, "--limit", "500")
        assert data["incident"]["status"] == "acknowledged"
        assert data["evaluations"][0]["id"] == result.evaluation_id
        assert data["gaps"] and data["audit"][-1]["note"] == "secret"
        assert {e["event"] for e in data["events"]} == set(
            result.incident_candidate().evidence_event_ids
        )
        assert all(e["state"] == "available" for e in data["events"])
        assert any(e["metadata"]["old_path"] for e in data["events"])
        report = command("export", key, "--limit", "500")
        assert (
            report["evaluations"][0]["evaluation"] == report["events"][0]["evaluation"]
        )
        assert report["partial"] and report["paths_redacted"]
        assert all(
            k not in json.dumps(report)
            for k in ("secret", "reviewer", "file_path", "kuyebiko.db", "process_guid")
        )
        assert "file_path" in json.dumps(command("export", key, "--include-paths"))
    finally:
        get_settings.cache_clear()


def test_concurrent_retry_and_lifecycle(tmp_path):
    async def exercise(store):
        res, ctx = sample()
        one, two, _ = await asyncio.gather(
            store.record(res, ctx), store.record(res, ctx), store.list_incidents()
        )
        assert one == two
        assert len((await store.timeline(one))["evaluations"]) == 1
        await store.change(one, "operator", Status.INVESTIGATING)
        with pytest.raises(ValueError):
            await store.change(one, "operator", Status.ACKNOWLEDGED)
        second = res.model_copy(update={"evaluation_id": "second"})
        assert await store.record(second, ctx) == one
        first = await store.timeline(one, 1)
        following = await store.timeline(one, 1, 1)
        assert first["more"] and export_page(first)["partial"]
        assert first["events"] != following["events"]
        assert first["incident"]["status"] == "investigating"
        assert len((await store.timeline(one))["audit"]) == 2
        await store.change(one, "operator", Status.FALSE_POSITIVE, "known batch")
        assert await store.record(res, ctx) == one
        new = await store.record(res.model_copy(update={"evaluation_id": "third"}), ctx)
        assert new != one
        with pytest.raises(ValueError):
            await store.change(one, "operator", Status.RESOLVED)
        with pytest.raises(ValueError):
            await store.timeline(one, 501)
        with pytest.raises(KeyError):
            await store.timeline("unknown")
        with pytest.raises(ValueError):
            await store.record(res.model_copy(update={"root_id": "other"}), ctx)
        later = res.model_copy(
            update={
                "evaluation_id": "late",
                "window_start_utc": res.window_start_utc + timedelta(hours=1),
                "window_end_utc": res.window_end_utc + timedelta(hours=1),
            }
        )
        assert await store.record(later, ctx) not in {one, new}

    run(tmp_path, exercise)


def test_retention_and_missing_references(tmp_path):
    async def exercise(store):
        res, ctx = sample()
        now = datetime.now(UTC)
        key = await store.record(res, ctx)
        assert (await store.cleanup(now + timedelta(days=13)))["expired"] == 0
        assert (await store.cleanup(now + timedelta(days=15), batch=1))["expired"] == 1
        await store.cleanup(now + timedelta(days=100))
        data = await store.timeline(key)
        assert all(
            e["state"] == "expired" and not e["metadata"] for e in data["events"]
        )
        assert export_page(data)["partial"]
        assert "kuyebiko.db" not in json.dumps(data)
        await store.change(key, "owner", Status.RESOLVED)
        assert (await store.cleanup(now + timedelta(days=91)))["closed"] == 1
        assert not await store.list_incidents()
        async with store.transaction() as c:
            for table in ("links", "evidence", "audit", "evaluations"):
                assert (
                    await c.exec_driver_sql(f"SELECT count(*) FROM {table}")
                ).scalar() == 0
        key = await store.record(res, None)
        assert (await store.timeline(key))["events"][0]["state"] == "missing"

    run(tmp_path, exercise)


def test_migration_copy_and_failed_ddl(tmp_path):
    original = tmp_path / "old.db"
    with sqlite3.connect(original) as c:
        c.execute("CREATE TABLE prior(value TEXT)")
        c.execute("INSERT INTO prior VALUES ('keep')")
    c.close()
    dest = create_test_database(tmp_path).database_path
    shutil.copyfile(original, dest)

    async def exercise(store):
        await store.db.initialize()
        assert await store.db.integrity_check() == "ok"

    run(tmp_path, exercise)
    with sqlite3.connect(dest) as c:
        assert c.execute("SELECT * FROM prior").fetchone() == ("keep",)
        assert c.execute("PRAGMA user_version").fetchone() == (2,)
        c.execute("PRAGMA user_version=99")
    c.close()
    with pytest.raises(RuntimeError, match="Unsupported"):
        run(tmp_path, exercise)
    failed = tmp_path / "failed"
    path = create_test_database(failed).database_path
    with sqlite3.connect(path) as c:
        c.execute("CREATE TABLE audit(x)")
    c.close()
    with pytest.raises(SQLAlchemyError):
        run(failed, exercise)
    with sqlite3.connect(path) as c:
        assert c.execute("PRAGMA user_version").fetchone() == (0,)
        assert not c.execute(
            "SELECT name FROM sqlite_master WHERE name='roots'"
        ).fetchone()
    c.close()


def test_corruption_does_not_recreate(tmp_path):
    db = create_test_database(tmp_path)
    damaged = b"broken database" * 100
    db.database_path.write_bytes(damaged)
    with pytest.raises(RuntimeError, match="unavailable"):
        with IncidentWriter(IncidentStore(db)):
            pytest.fail("Damage ignored")
    assert db.database_path.read_bytes() == damaged


def test_locked_writer_full_disk_and_rollback(tmp_path):
    async def exercise(store):
        res, ctx = sample()
        async with store.db.engine.connect() as c:
            await c.exec_driver_sql("PRAGMA busy_timeout=50")
        lock = sqlite3.connect(store.db.database_path)
        try:
            lock.execute("BEGIN IMMEDIATE")
            with pytest.raises(SQLAlchemyError, match="locked"):
                await store.record(res, ctx)
        finally:
            lock.close()
        async with store.transaction(True) as c:
            await c.exec_driver_sql("""CREATE TRIGGER fail BEFORE INSERT ON links
                BEGIN SELECT RAISE(ABORT,'disk full'); END""")
        with pytest.raises(SQLAlchemyError, match="disk full"):
            await store.record(res, ctx)
        assert await store.list_incidents() == []
        async with store.transaction(True) as c:
            assert (
                await c.exec_driver_sql("SELECT count(*) FROM evidence")
            ).scalar() == 0
            await c.exec_driver_sql("DROP TRIGGER fail")
        with pytest.raises(asyncio.CancelledError):
            async with store.transaction(True) as c:
                await c.exec_driver_sql("INSERT INTO roots VALUES('interrupted')")
                raise asyncio.CancelledError
        async with store.transaction() as c:
            assert (await c.exec_driver_sql("SELECT count(*) FROM roots")).scalar() == 0
        assert await store.record(res, ctx)

    run(tmp_path, exercise)


def test_bounded_queue_reports_overflow(tmp_path):
    writer = IncidentWriter(IncidentStore(create_test_database(tmp_path)), capacity=1)
    res, ctx = sample()
    writer.submit(res, ctx)
    writer.submit(res, ctx)
    assert writer.dropped == 1
    with pytest.raises(RuntimeError, match="1 dropped"):
        with writer:
            pass


def test_sqlite_full_and_recovery(tmp_path):
    async def exercise(store):
        res, ctx = sample()
        async with store.db.engine.connect() as c:
            pages = (await c.exec_driver_sql("PRAGMA page_count")).scalar_one()
            await c.exec_driver_sql(f"PRAGMA max_page_count={pages}")
        with pytest.raises(SQLAlchemyError, match="database or disk is full"):
            await store.record(res, ctx)
        assert not await store.list_incidents()
        async with store.db.engine.connect() as c:
            await c.exec_driver_sql("PRAGMA max_page_count=100000")
        assert await store.record(res, ctx)

    run(tmp_path, exercise)


def test_attribution_is_per_evaluation_and_expires(tmp_path):
    async def exercise(store):
        res, ctx = sample()
        key = await store.record(res, ctx)
        entry = (await store.timeline(key))["events"][0]
        attr = dict(
            event_id=entry["event"],
            state="correlated",
            process=dict(
                pid=42,
                image_name="private.exe",
                process_guid="unique",
                command_line="secret",
            ),
        )
        second = res.model_copy(
            update={"evaluation_id": "new", "metadata": {"attributions": [attr]}}
        )
        assert await store.record(second, ctx) == key
        data = await store.timeline(key, 500)
        assert len([e for e in data["events"] if e["attribution"]]) == 1
        assert "private.exe" in json.dumps(data) and "secret" not in json.dumps(data)
        assert "private.exe" not in json.dumps(export_page(data, include_paths=True))
        await store.cleanup(datetime.now(UTC) + timedelta(days=15))
        assert "private.exe" not in json.dumps(await store.timeline(key, 500))

    run(tmp_path, exercise)


def test_root_isolation_conflicts_and_benign_activity(tmp_path):
    async def exercise(store):
        benign = scenario(17, benign=True)
        assert await store.record(benign.evaluate_root("r", END), None) is None
        res, ctx = sample()
        key = await store.record(res, ctx)
        second = res.model_copy(update={"root_id": "s", "evaluation_id": "other"})
        other = await store.record(second, None)
        assert other != key
        assert all(
            e["state"] == "missing" for e in (await store.timeline(other))["events"]
        )
        with pytest.raises(ValueError, match="conflict"):
            await store.record(
                second.model_copy(update={"evaluation_id": res.evaluation_id}), None
            )
        with pytest.raises(SQLAlchemyError, match="Conflicting event"):
            await store.record(*sample())
        assert len((await store.timeline(key))["evaluations"]) == 1

    run(tmp_path, exercise)


def test_monitor_rejects_self_observation(tmp_path, monkeypatch):
    monkeypatch.setenv("KUYEBIKO_DATABASE_PATH", str(tmp_path / "history.db"))
    monkeypatch.setattr(
        sys, "argv", ["kuyebiko", "monitor", str(tmp_path), "--persist"]
    )
    get_settings.cache_clear()
    try:
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 2
        assert not (tmp_path / "history.db").exists()
    finally:
        get_settings.cache_clear()


def test_writer_reports_cleanup_failure_but_drains_records(tmp_path, monkeypatch):
    store = IncidentStore(create_test_database(tmp_path))

    async def fail(*args):
        raise OSError("retention unavailable")

    monkeypatch.setattr(store, "cleanup", fail)
    writer = IncidentWriter(store)
    writer.submit(*sample())
    with pytest.raises(RuntimeError, match="1 failures"):
        with writer:
            pass

    async def verify(reopened):
        assert len(await reopened.list_incidents()) == 1

    run(tmp_path, verify)


@pytest.mark.skipif(sys.platform != "win32", reason="Native watcher")
def test_live_persistent_cli_shutdown(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from kuyebiko import main as cli

    folder = tmp_path / "watched"
    folder.mkdir()
    path = tmp_path / "history.db"
    monkeypatch.setenv("KUYEBIKO_DATABASE_PATH", str(path))
    monkeypatch.setattr(sys, "argv", ["kuyebiko", "monitor", str(folder), "--persist"])

    def stop(seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "time", SimpleNamespace(sleep=stop))
    get_settings.cache_clear()
    try:
        main()
        assert "active_watchers" in capsys.readouterr().out
        with sqlite3.connect(path) as c:
            assert c.execute("PRAGMA integrity_check").fetchone() == ("ok",)
            assert c.execute("SELECT count(*) FROM incidents").fetchone() == (0,)
        c.close()
    finally:
        get_settings.cache_clear()
