"""Allowlisted, paged export. Free text and source identifiers stay local."""

from hashlib import sha256
from pathlib import PureWindowsPath

from kuyebiko.storage.schema import VERSION


def reference(value: str) -> str:
    return sha256(value.encode()).hexdigest()


def project(row, keys):
    return {k: row[k] for k in keys.split()}


def export_page(data: dict, *, include_paths: bool = False) -> dict:
    info = project(
        data["incident"],
        "id status first_seen last_seen model score severity confidence",
    )
    evaluations = []
    for row in data["evaluations"]:
        decision = row["decision"]
        item = project(row, "recorded start end outcome omitted")
        item["evaluation"] = reference(row["id"])
        item.update(
            project(
                decision,
                "model_version score severity confidence "
                "confidence_score telemetry_coverage policy_coverage "
                "evidence_completeness "
                "source_health numerator denominator",
            )
        )
        item["limitations_count"] = len(decision["limitations"])
        item["signals"] = [
            project(s, "signal_id weight points eligible triggered evidence_count")
            for s in decision["contributions"]
        ]
        evaluations.append(item)
    events = []
    for row in data["events"]:
        item = project(row, "seen state signals evaluation")
        item["evaluation"] = reference(row["evaluation"])
        item["event"] = reference(row["event"])
        meta = row["metadata"]
        if meta:
            item.update(project(meta, "source event_type quality"))
            if include_paths:
                for key in ("file_path", "old_path"):
                    path = meta.get(key)
                    if (
                        path
                        and not PureWindowsPath(path).anchor
                        and ":" not in path
                        and (".." not in PureWindowsPath(path).parts)
                    ):
                        item[key] = path
        events.append(item)
    return dict(
        schema_version=VERSION,
        incident=info,
        evaluations=evaluations,
        events=events,
        gaps=[g["recorded"] for g in data["gaps"]],
        actions=[project(a, "at action") for a in data["audit"]],
        paths_redacted=not include_paths,
        offset=data["offset"],
        limit=data["limit"],
        more=data["more"],
        partial=bool(
            data["offset"]
            or data["more"]
            or data["gaps"]
            or any(e["state"] != "available" for e in events)
            or any(
                e["omitted"] or e["limitations_count"] or e["evidence_completeness"] < 1
                for e in evaluations
            )
        ),
    )
