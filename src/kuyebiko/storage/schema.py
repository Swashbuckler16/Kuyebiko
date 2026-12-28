"""Ordered SQLite migrations. The pre-incident database had user_version 0."""

from sqlalchemy.ext.asyncio import AsyncConnection

from kuyebiko.integrity.ledger import baseline, verify

VERSION = 2
DDL = (
    """CREATE TABLE roots(root TEXT PRIMARY KEY NOT NULL)""",
    """CREATE TABLE incidents(
      id TEXT PRIMARY KEY NOT NULL, root TEXT NOT NULL REFERENCES roots,
      status TEXT NOT NULL CHECK(status IN
        ('open','acknowledged','investigating','resolved','false_positive')),
      first_seen TEXT NOT NULL,last_seen TEXT NOT NULL, updated TEXT NOT NULL,
      model TEXT NOT NULL, families TEXT NOT NULL,
      CHECK(first_seen<=last_seen), UNIQUE(id,root))""",
    "CREATE INDEX active ON incidents(root,model,last_seen DESC)",
    "CREATE INDEX retention ON incidents(updated)",
    """CREATE TABLE evaluations(
      id TEXT PRIMARY KEY NOT NULL, incident TEXT, root TEXT NOT NULL REFERENCES roots,
      recorded TEXT NOT NULL, start TEXT NOT NULL,end TEXT NOT NULL,
      outcome TEXT NOT NULL, decision TEXT NOT NULL, gaps TEXT NOT NULL,
      attribution TEXT NOT NULL, omitted INTEGER NOT NULL,
      UNIQUE(id,root),
      FOREIGN KEY(incident,root) REFERENCES incidents(id,root) ON DELETE CASCADE)""",
    "CREATE INDEX history ON evaluations(incident,recorded,id)",
    "CREATE INDEX gaps ON evaluations(root,recorded)",
    """CREATE TABLE evidence(
      root TEXT NOT NULL REFERENCES roots,event TEXT NOT NULL,seen TEXT,
      saved TEXT NOT NULL, payload TEXT, PRIMARY KEY(root,event))""",
    "CREATE INDEX expiry ON evidence(saved) WHERE payload IS NOT NULL",
    """CREATE TABLE links(
      evaluation TEXT NOT NULL,root TEXT NOT NULL,event TEXT NOT NULL,
      signals TEXT NOT NULL, attribution TEXT,
      PRIMARY KEY(evaluation,event),
      FOREIGN KEY(evaluation,root) REFERENCES evaluations(id,root) ON DELETE CASCADE,
      FOREIGN KEY(root,event) REFERENCES evidence(root,event))""",
    "CREATE INDEX linked ON links(root,event)",
    """CREATE TABLE audit(
      seq INTEGER PRIMARY KEY,
      incident TEXT NOT NULL REFERENCES incidents ON DELETE CASCADE,
      at TEXT NOT NULL,action TEXT NOT NULL,actor TEXT NOT NULL,note TEXT NOT NULL)""",
    "CREATE INDEX actions ON audit(incident,seq)",
    """CREATE TRIGGER check_event BEFORE INSERT ON evidence
       WHEN NEW.seen IS NOT NULL AND EXISTS (
       SELECT 1 FROM evidence WHERE root=NEW.root AND event=NEW.event
       AND seen IS NOT NULL AND (seen<>NEW.seen OR payload<>NEW.payload))
       BEGIN SELECT RAISE(ABORT,'Conflicting event identity'); END""",
    """CREATE TRIGGER unlink AFTER DELETE ON links BEGIN
      DELETE FROM evidence WHERE root=OLD.root AND event=OLD.event AND NOT EXISTS
      (SELECT 1 FROM links WHERE root=OLD.root AND event=OLD.event);
      END""",
)


async def migrate(conn: AsyncConnection) -> None:
    # Explicit BEGIN includes DDL even with sqlite3's legacy transaction mode.
    await conn.exec_driver_sql("BEGIN IMMEDIATE")
    version = (await conn.exec_driver_sql("PRAGMA user_version")).scalar_one()
    if version not in (0, 1, VERSION):
        raise RuntimeError("Unsupported incident schema")
    if (await conn.exec_driver_sql("PRAGMA integrity_check")).scalars().all() != ["ok"]:
        raise RuntimeError("Database integrity check failed")
    if version == 0:
        for statement in DDL:
            await conn.exec_driver_sql(statement)
    if version < 2:
        await baseline(conn)
        await conn.exec_driver_sql(f"PRAGMA user_version={VERSION}")
    else:
        await verify(conn)
    if (await conn.exec_driver_sql("PRAGMA foreign_key_check")).first():
        raise RuntimeError("Broken incident references")
    for table in ("roots", "incidents", "evaluations", "evidence", "links", "audit"):
        await conn.exec_driver_sql(f"SELECT * FROM {table} LIMIT 0")
