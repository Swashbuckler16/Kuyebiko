"""Explicit local host controls. No autostart, elevation or process termination."""

import json
import os
import sqlite3
import time
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from kuyebiko.integrity.manifest import ManifestMismatch, check

STALE = 10


def now():
    return datetime.now(UTC).timestamp()


def location(database: Path) -> Path:
    return database.with_name(database.name + ".agent.db")


def status(conn, clock):
    row = conn.execute("SELECT session,checked,state,details,stop FROM host").fetchone()
    if not row:
        return {"state": "absent"}
    session, checked, state, details, stop = row
    if state in {"starting", "healthy", "degraded", "stopping"} and not (
        0 <= clock - checked <= STALE
    ):
        state = "stale"
    return dict(
        session=session,
        last_check=checked,
        state=state,
        stop_requested=bool(stop),
        details=json.loads(details),
    )


def control(database: Path, action: str) -> dict:
    path = location(database)
    if not path.exists():
        return {"state": "absent"}
    with closing(sqlite3.connect(path, timeout=2)) as conn, conn:
        if action == "stop":
            conn.execute("""UPDATE host SET stop=1 WHERE state IN
                ('starting','healthy','degraded')""")
        data = status(conn, now())
        if action == "history":
            data["history"] = [
                dict(session=s, at=t, state=k, reason=r)
                for s, t, k, r in conn.execute("""SELECT session,at,state,reason
                    FROM history ORDER BY seq DESC LIMIT 100""")
            ]
        return data


@contextmanager
def exclusive(path):
    # Kernel-owned lock automatically releases after process exit.
    with path.open("a+b") as handle:
        handle.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


class Agent:
    def __init__(self, conn, manifest):
        self.conn = conn
        self.manifest = manifest
        self.baseline = None
        self.session = str(uuid4())
        self.previous = None
        self.last_check = None
        self.last_progress = None
        self.last_observation = None
        self.processed = 0
        self.root_ids = []
        self.next_check = 0
        self.next_verify = 0
        self.source_gaps = {}
        self.details = {}

    def publish(self, state, reason=""):
        timestamp = now()
        with self.conn:
            if self.previous != (state, reason):
                self.conn.execute(
                    "INSERT INTO history(session,at,state,reason) VALUES(?,?,?,?)",
                    (self.session, timestamp, state, reason),
                )
                self.conn.execute(
                    "DELETE FROM history WHERE seq <= "
                    "(SELECT max(seq)-1000 FROM history)"
                )
            self.conn.execute(
                """UPDATE host SET checked=?,state=?,details=?
                WHERE session=?""",
                (
                    timestamp,
                    state,
                    json.dumps(self.details | {"reason": reason}),
                    self.session,
                ),
            )
        self.previous = (state, reason)

    def tick(self, snapshot, sources, sink):
        clock = time.monotonic()
        if clock < self.next_check:
            return False
        self.next_check = clock + 1
        if self.conn.execute("SELECT stop FROM host").fetchone()[0]:
            self.publish("stopping", "requested")
            return True
        if clock >= self.next_verify:
            if self.manifest.read_bytes() != self.baseline:
                raise ManifestMismatch("Trusted inventory changed during session")
            check(self.manifest)
            self.next_verify = clock + 60
        reasons = []
        if self.last_check is not None and clock - self.last_check > STALE:
            self.publish("degraded", "heartbeat_gap")
        self.last_check = clock
        if snapshot.total_processed != self.processed:
            self.processed = snapshot.total_processed
            self.last_observation = now()
            self.last_progress = clock
        if snapshot.current_queue_depth == 0 or self.last_progress is None:
            self.last_progress = clock
        elif clock - self.last_progress > STALE:
            reasons.append("worker_stalled")
        if (
            snapshot.health != "healthy"
            or snapshot.active_watchers != snapshot.registered_watchers
        ):
            reasons.append("pipeline")
        if sink.error or sink.failures or sink.dropped:
            reasons.append("storage")
        for key, item in sources.items():
            if item["gaps"] > self.source_gaps.get(key, 0):
                self.publish("degraded", key + "_gap")
            self.source_gaps[key] = item["gaps"]
            if item["health"] not in ("disabled", "healthy"):
                reasons.append(key)
        self.details = dict(
            processed=self.processed,
            roots=self.root_ids,
            last_observation=self.last_observation,
            sources=sources,
            storage_failures=sink.failures,
            storage_dropped=sink.dropped,
            pipeline=snapshot.health,
            watchers=snapshot.active_watchers,
            manifest_checked=True,
            storage_error=sink.last_error,
        )
        self.publish("degraded" if reasons else "healthy", ",".join(sorted(reasons)))
        return False


@contextmanager
def host(database: Path, manifest: Path):
    path = location(database)
    with (
        exclusive(path.with_suffix(".lock")),
        closing(sqlite3.connect(path, timeout=2)) as conn,
    ):
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS host(
                id INTEGER PRIMARY KEY CHECK(id=1), session TEXT,checked REAL,
                state TEXT, details TEXT, stop INTEGER);
            CREATE TABLE IF NOT EXISTS history(
                seq INTEGER PRIMARY KEY, session TEXT,at REAL,state TEXT,reason TEXT);
        """)
        agent = Agent(conn, manifest)
        with conn:
            conn.execute("""INSERT INTO history(session,at,state,reason)
                SELECT session,checked,'gap','unclean_exit' FROM host
                WHERE state NOT IN ('stopped','failed')""")
            conn.execute(
                "INSERT OR REPLACE INTO host VALUES(1,?,?,'starting','{}',0)",
                (agent.session, now()),
            )
        agent.publish("starting")
        try:
            agent.baseline = manifest.read_bytes()
            check(manifest)
            yield agent
        except BaseException as exc:
            agent.publish("failed", type(exc).__name__)
            raise
        else:
            agent.publish("stopped")
