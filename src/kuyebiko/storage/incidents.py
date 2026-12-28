"""Transactional incident assembly and investigation queries."""

import json
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import text

from kuyebiko.detection.context import DetectionContext
from kuyebiko.detection.models import DetectionResult
from kuyebiko.detection.risk import RiskDecision
from kuyebiko.integrity.ledger import append, fingerprint, verify
from kuyebiko.models.incidents import IncidentStatus
from kuyebiko.storage.database import Database

CLOSED = {"resolved", "false_positive"}
TRANSITIONS = {
    "open": {"acknowledged", "investigating", *CLOSED},
    "acknowledged": {"investigating", *CLOSED},
    "investigating": CLOSED,
}


def stamp(t: datetime) -> str:
    if t.utcoffset() is None:
        raise ValueError("UTC offset required")
    return t.astimezone(UTC).isoformat(timespec="microseconds")


def page(limit: int, offset: int):
    if not 1 <= limit <= 500 or offset < 0:
        raise ValueError("Invalid page")
    return {"limit": limit, "offset": offset}


def relevant(result: DetectionResult) -> bool:
    return bool(
        result.risk
        and (
            result.is_telemetry_degraded
            or result.evaluation_errors
            or result.risk.severity in {"medium", "high", "critical"}
        )
    )


def observations(result, context):
    """Project only referenced file metadata. Never serialize raw context."""
    signals = {}
    supported = {row.signal_id for row in result.risk.contributions if row.points}
    for signal in result.signal_results:
        if signal.signal_id in supported:
            for key in signal.evidence_event_ids:
                if key.strip():
                    signals.setdefault(key, set()).add(signal.signal_id)
    files = {}
    if context:
        if context.root_id != result.root_id:
            raise ValueError("Context root mismatch")
        for window in (context, *context.config.get("horizons", {}).values()):
            for e in window.events:
                if e.root_id == result.root_id and e.event_id in signals:
                    files[e.event_id] = e
    bound = {a["event_id"]: a for a in result.metadata.get("attributions", [])}
    for key, ids in signals.items():
        event = files.get(key)
        payload = None
        attribution = None
        if event:
            payload = event.model_dump(
                mode="json",
                include={
                    "file_path",
                    "old_path",
                    "event_type",
                    "source",
                    "quality",
                    "sequence_number",
                },
            )
            if key in bound:
                attr = bound[key]
                process = {
                    k: attr["process"][k] for k in ("pid", "image_name", "process_guid")
                }
                attribution = json.dumps(dict(process=process, state=attr["state"]))
        yield dict(
            event=key,
            attribution=attribution,
            seen=stamp(event.timestamp_utc) if event else None,
            payload=json.dumps(payload) if payload else None,
            signals=json.dumps(sorted(ids)),
        )


class IncidentStore:
    def __init__(self, database: Database):
        self.db = database

    @asynccontextmanager
    async def transaction(self, write=False):
        async with self.db.engine.begin() as conn:
            await conn.exec_driver_sql("BEGIN IMMEDIATE" if write else "BEGIN")
            seq, previous, state = await verify(conn)
            yield conn
            if write:
                current = await fingerprint(conn)
                if current != state:
                    await append(conn, seq + 1, previous, current)

    async def record(
        self, result: DetectionResult, context: DetectionContext | None
    ) -> str | None:
        if not relevant(result):
            return None
        # Raw explanations can contain example paths. Retain structured
        # metrics, votes and exclusions without duplicating file metadata.
        risk = result.risk.model_copy(
            update={
                "contributions": tuple(
                    row.model_copy(
                        update={
                            "rationale": row.excluded
                            or (
                                "triggered"
                                if row.triggered
                                else "below detection criteria"
                            )
                        }
                    )
                    for row in result.risk.contributions
                )
            }
        )
        candidate = (
            result.incident_candidate()
            if risk.severity in {"medium", "high", "critical"}
            else None
        )
        rows = list(observations(result, context)) if candidate else []
        data = dict(
            root=result.root_id,
            eid=result.evaluation_id,
            recorded=stamp(result.evaluated_at_utc),
            start=stamp(result.window_start_utc),
            end=stamp(result.window_end_utc),
            model=risk.model_version,
            outcome=result.outcome.value,
            decision=risk.model_dump_json(),
            gaps=json.dumps(
                result.degradation_reasons
                + (["evaluation_error"] if result.evaluation_errors else [])
            ),
            attribution=result.metadata.get("attribution_default", "unavailable"),
            omitted=result.metadata.get("omitted_attributions", 0),
            incident=None,
        )
        async with self.transaction(True) as c:
            prior = (
                await c.execute(
                    text(
                        "SELECT root,incident,decision FROM evaluations WHERE id=:eid"
                    ),
                    data,
                )
            ).first()
            if prior:
                if prior.root != result.root_id or prior.decision != data["decision"]:
                    raise ValueError("Evaluation ID conflict")
                return prior.incident
            await c.execute(text("INSERT OR IGNORE INTO roots VALUES(:root)"), data)
            if candidate:
                data["incident"] = await self._assemble(c, data, candidate)
            await c.execute(
                text("""INSERT INTO evaluations VALUES
                (:eid,:incident,:root,:recorded,:start,:end,:outcome,:decision,:gaps,
                :attribution,:omitted)"""),
                data,
            )
            if rows:
                for row in rows:
                    row.update(
                        root=result.root_id,
                        eid=result.evaluation_id,
                        saved=data["recorded"],
                    )
                await c.execute(
                    text("""INSERT INTO evidence VALUES
                    (:root,:event,:seen,:saved,:payload)
                    ON CONFLICT(root,event) DO UPDATE SET
                    seen=excluded.seen,payload=excluded.payload,saved=excluded.saved
                    WHERE evidence.seen IS NULL AND excluded.seen IS NOT NULL"""),
                    rows,
                )
                await c.execute(
                    text("""INSERT INTO links VALUES
                    (:eid,:root,:event,:signals,:attribution)"""),
                    rows,
                )
                # Never restore process data for expired or absent evidence.
                await c.execute(
                    text("""UPDATE links SET attribution=NULL
                    WHERE evaluation=:eid AND attribution IS NOT NULL AND NOT EXISTS
                    (SELECT 1 FROM evidence WHERE root=links.root AND event=links.event
                     AND payload IS NOT NULL)"""),
                    data,
                )
            return data["incident"]

    async def _assemble(self, c, data, candidate):
        families = set(candidate.signal_families)
        data["cutoff"] = stamp(candidate.first_seen - timedelta(minutes=5))
        data["until"] = stamp(candidate.last_seen + timedelta(minutes=5))
        matches = await c.execute(
            text("""SELECT id,families FROM incidents
            WHERE root=:root AND model=:model AND last_seen>=:cutoff
            AND first_seen<=:until AND status NOT IN ('resolved','false_positive')
            ORDER BY last_seen DESC,id"""),
            data,
        )
        for match in matches:
            previous = set(json.loads(match.families))
            if families & previous:
                data.update(
                    id=match.id, families=json.dumps(sorted(previous | families))
                )
                await c.execute(
                    text("""UPDATE incidents SET first_seen=min(first_seen,:start),
                    last_seen=max(last_seen,:end),updated=max(updated,:recorded),
                    families=:families WHERE id=:id"""),
                    data,
                )
                return match.id
        data.update(id=str(uuid4()), families=json.dumps(sorted(families)))
        await c.execute(
            text("""INSERT INTO incidents VALUES
            (:id,:root,'open',:start,:end,:recorded,:model,:families)"""),
            data,
        )
        await c.execute(
            text("""INSERT INTO audit(incident,at,action,actor,note)
            VALUES(:id,:recorded,'open','detector','')"""),
            data,
        )
        return data["id"]

    async def change(
        self,
        incident: str,
        actor: str,
        status: IncidentStatus | None = None,
        note: str = "",
    ) -> None:
        actor, note = actor.strip(), note.strip()
        if not actor or len(actor) > 128 or len(note) > 2000 or not (status or note):
            raise ValueError("Provide an actor and a valid transition or note")
        async with self.transaction(True) as c:
            args = dict(
                id=incident, at=stamp(datetime.now(UTC)), actor=actor, note=note
            )
            current = (
                await c.execute(text("SELECT status FROM incidents WHERE id=:id"), args)
            ).scalar_one_or_none()
            if not current:
                raise KeyError(incident)
            if status and status not in TRANSITIONS.get(current, set()):
                raise ValueError("Invalid incident transition")
            args.update(status=status or current, action=status or "note")
            await c.execute(
                text("""UPDATE incidents SET status=:status,
                updated=max(updated,:at) WHERE id=:id"""),
                args,
            )
            await c.execute(
                text("""INSERT INTO audit(incident,at,action,actor,note)
                VALUES(:id,:at,:action,:actor,:note)"""),
                args,
            )

    async def list_incidents(self, limit: int = 50, offset: int = 0) -> list[dict]:
        async with self.transaction() as c:
            rows = await c.execute(
                text("""SELECT i.*,e.decision FROM incidents i
                JOIN evaluations e ON e.id=(SELECT id FROM evaluations
                WHERE incident=i.id ORDER BY recorded DESC,id DESC LIMIT 1)
                ORDER BY i.last_seen DESC,i.id LIMIT :limit OFFSET :offset"""),
                page(limit, offset),
            )
            return [summary(dict(row)) for row in rows.mappings()]

    async def search(
        self, filters: dict, offset: int = 0, limit: int = 30
    ) -> tuple[list[dict], list[str]]:
        """Filter the latest evaluation of each case before paging."""
        args = page(limit, offset)
        args.update(
            {
                key: filters.get(key)
                for key in (
                    "severity",
                    "confidence",
                    "status",
                    "root",
                    "since",
                    "coverage",
                )
            }
        )
        order = {
            "Newest": "last_seen DESC",
            "Oldest": "last_seen ASC",
            "Highest risk": "score DESC,last_seen DESC",
        }[filters.get("sort", "Newest")]
        query = (
            """WITH latest AS (
            SELECT i.*,e.outcome,
                json_extract(e.decision,'$.score') AS score,
                json_extract(e.decision,'$.confidence') AS confidence,
                json_extract(e.decision,'$.severity') AS severity,
                json_extract(e.decision,'$.telemetry_coverage') AS coverage
            FROM incidents i JOIN evaluations e ON e.id=(
                SELECT id FROM evaluations WHERE incident=i.id
                ORDER BY recorded DESC,id DESC LIMIT 1))
            SELECT *,count(*) OVER() AS matches FROM latest
            WHERE (:severity IS NULL OR severity=:severity)
            AND (:confidence IS NULL OR confidence=:confidence)
            AND (:status IS NULL OR status=:status)
            AND (:root IS NULL OR root=:root)
            AND (:since IS NULL OR last_seen>=:since)
            AND (:coverage IS NULL OR coverage>=:coverage)
            ORDER BY """
            + order
            + ",id LIMIT :limit OFFSET :offset"
        )
        async with self.transaction() as c:
            result = await c.execute(text(query), args)
            rows = [dict(row) for row in result.mappings()]
            roots = (
                (
                    await c.exec_driver_sql(
                        "SELECT root FROM roots ORDER BY root LIMIT 500"
                    )
                )
                .scalars()
                .all()
            )
            return rows, list(roots)

    async def overview(self) -> dict:
        async with self.transaction() as c:
            counts = (
                (
                    await c.exec_driver_sql("""SELECT count(*) AS total,
                count(CASE WHEN status NOT IN ('resolved','false_positive')
                THEN 1 END) AS active FROM incidents""")
                )
                .mappings()
                .one()
            )
            recent = await c.exec_driver_sql("""SELECT i.id,i.root,i.status,i.last_seen,
                json_extract(e.decision,'$.severity') AS severity,
                json_extract(e.decision,'$.score') AS score,
                json_extract(e.decision,'$.confidence') AS confidence,
                json_extract(e.decision,'$.telemetry_coverage') AS coverage,e.outcome
                FROM incidents i JOIN evaluations e ON e.id=(
                SELECT id FROM evaluations WHERE incident=i.id
                ORDER BY recorded DESC,id DESC LIMIT 1)
                ORDER BY last_seen DESC,i.id LIMIT 6""")
            gaps = await c.exec_driver_sql("""SELECT recorded,gaps,root,
                count(*) OVER() AS total FROM evaluations WHERE incident IS NULL
                ORDER BY recorded DESC LIMIT 10""")
            return dict(counts) | dict(
                recent=[dict(r) for r in recent.mappings()],
                gaps=[dict(r) for r in gaps.mappings()],
            )

    async def gaps(self, limit: int = 100, offset: int = 0) -> list[dict]:
        async with self.transaction() as c:
            rows = await c.execute(
                text("""SELECT root,recorded,start,end,gaps
                FROM evaluations WHERE incident IS NULL ORDER BY recorded DESC,id
                LIMIT :limit OFFSET :offset"""),
                page(limit, offset),
            )
            return [
                dict(row) | {"gaps": json.loads(row.gaps)} for row in rows.mappings()
            ]

    async def timeline(self, incident: str, limit: int = 100, offset: int = 0) -> dict:
        async with self.transaction() as c:
            return await snapshot(c, incident, page(limit, offset))

    async def cleanup(self, now: datetime, batch: int = 1000) -> dict:
        if not 1 <= batch <= 10000:
            raise ValueError("Invalid batch size")
        cfg = self.db.settings
        args = dict(
            raw=stamp(now - timedelta(days=cfg.raw_event_retention_days)),
            summary=stamp(now - timedelta(days=cfg.incident_retention_days)),
            batch=batch,
        )
        async with self.transaction(True) as c:
            await c.execute(
                text("""UPDATE links SET attribution=NULL WHERE
                (root,event) IN (SELECT root,event FROM evidence WHERE saved<:raw
                 AND payload IS NOT NULL ORDER BY saved,rowid LIMIT :batch)"""),
                args,
            )
            expired = await c.execute(
                text("""UPDATE evidence SET payload=NULL WHERE rowid IN
                (SELECT rowid FROM evidence WHERE saved<:raw AND payload IS NOT NULL
                ORDER BY saved,rowid LIMIT :batch)"""),
                args,
            )
            gaps = await c.execute(
                text("""DELETE FROM evaluations WHERE id IN
                (SELECT id FROM evaluations WHERE incident IS NULL AND recorded<:summary
                LIMIT :batch)"""),
                args,
            )
            closed = await c.execute(
                text("""DELETE FROM incidents WHERE id IN
                (SELECT id FROM incidents WHERE status IN ('resolved','false_positive')
                AND updated<:summary LIMIT :batch)"""),
                args,
            )
            return dict(
                expired=expired.rowcount, gaps=gaps.rowcount, closed=closed.rowcount
            )


def summary(item):
    risk = RiskDecision.model_validate_json(item.pop("decision"))
    item["families"] = json.loads(item["families"])
    item.update(score=risk.score, severity=risk.severity, confidence=risk.confidence)
    return item


async def snapshot(c, incident, params):
    args = dict(id=incident, **params)
    head = (
        (
            await c.execute(
                text("""SELECT i.*,e.decision FROM incidents i JOIN evaluations e
        ON i.id=e.incident WHERE i.id=:id
        ORDER BY e.recorded DESC,e.id DESC LIMIT 1"""),
                args,
            )
        )
        .mappings()
        .first()
    )
    if head is None:
        raise KeyError(incident)
    info = summary(dict(head))
    args.update(root=info["root"], start=info["first_seen"], end=info["last_seen"])
    more = False

    async def query(sql):
        nonlocal more
        rows = await c.execute(
            text(sql + " LIMIT :limit OFFSET :offset"),
            args | {"limit": params["limit"] + 1},
        )
        items = [dict(row) for row in rows.mappings()]
        more |= len(items) > params["limit"]
        return items[: params["limit"]]

    evaluations = await query("""SELECT * FROM evaluations WHERE incident=:id
        ORDER BY recorded,id""")
    for row in evaluations:
        risk = RiskDecision.model_validate_json(row["decision"])
        row.update(
            decision=risk.model_dump(mode="json"),
            explanation=risk.summary(),
            gaps=json.loads(row["gaps"]),
        )
    gaps = await query("""SELECT recorded,gaps FROM evaluations WHERE incident IS NULL
        AND root=:root AND end>=:start AND start<=:end ORDER BY recorded,id""")
    for row in gaps:
        row["gaps"] = json.loads(row["gaps"])
    events = await query("""SELECT l.evaluation,l.event,l.signals,
        l.attribution,e.seen,e.payload
        FROM evaluations v JOIN links l ON l.evaluation=v.id
        JOIN evidence e ON e.root=l.root AND e.event=l.event WHERE v.incident=:id
        ORDER BY e.seen,l.event,l.evaluation""")
    for row in events:
        raw = row.pop("payload")
        row["attribution"] = (
            json.loads(row["attribution"]) if (raw and row["attribution"]) else None
        )
        row.update(
            signals=json.loads(row["signals"]),
            metadata=json.loads(raw) if raw else None,
            state="available" if raw else "expired" if row["seen"] else "missing",
        )
    audit = await query("SELECT * FROM audit WHERE incident=:id ORDER BY seq")
    return dict(
        incident=info,
        evaluations=evaluations,
        events=events,
        gaps=gaps,
        audit=audit,
        more=more,
        **params,
    )
