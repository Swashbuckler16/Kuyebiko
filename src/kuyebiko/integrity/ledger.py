"""Versioned local checkpoints over the retained incident state."""

import hashlib
import json
from datetime import UTC, datetime

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

TABLES = {
    "roots": "root",
    "incidents": "id",
    "evaluations": "id",
    "evidence": "root,event",
    "links": "evaluation,event",
    "audit": "seq",
}
GENESIS = "0" * 64


class IntegrityError(RuntimeError):
    """The local history no longer matches its recorded checkpoints."""


def encode(value) -> bytes:
    return (
        json.dumps(
            value, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        ).encode("utf8")
        + b"\n"
    )


async def fingerprint(conn: AsyncConnection) -> str:
    digest = hashlib.sha256(b"kuyebiko-state-v1\n")
    for table, order in TABLES.items():
        digest.update(encode(table))
        async with conn.stream(text(f"SELECT * FROM {table} ORDER BY {order}")) as rows:
            async for batch in rows.partitions(512):
                for row in batch:
                    digest.update(encode(tuple(row)))
    return digest.hexdigest()


def checksum(seq, at, previous, state):
    return hashlib.sha256(
        encode(["kuyebiko-chain-v1", seq, at, previous, state])
    ).hexdigest()


async def append(conn: AsyncConnection, seq: int, previous: str, state: str):
    at = datetime.now(UTC).isoformat(timespec="microseconds")
    await conn.exec_driver_sql(
        "INSERT INTO checkpoints VALUES(?,?,?,?,?)",
        (seq, at, previous, state, checksum(seq, at, previous, state)),
    )


async def baseline(conn: AsyncConnection):
    await conn.exec_driver_sql("""CREATE TABLE checkpoints(
        seq INTEGER PRIMARY KEY,at TEXT NOT NULL,previous TEXT NOT NULL,
        state TEXT NOT NULL,digest TEXT NOT NULL)""")
    await append(conn, 1, GENESIS, await fingerprint(conn))


async def verify(conn: AsyncConnection) -> tuple[int, str, str]:
    previous = GENESIS
    count = 0
    async with conn.stream(text("SELECT * FROM checkpoints ORDER BY seq")) as rows:
        async for seq, at, parent, state, digest in rows:
            count += 1
            if (
                seq != count
                or parent != previous
                or digest != checksum(seq, at, parent, state)
            ):
                raise IntegrityError(f"Invalid incident checkpoint {count}")
            previous = digest
    if not count or state != await fingerprint(conn):
        raise IntegrityError("Incident state mismatch or missing checkpoint")
    return count, previous, state
