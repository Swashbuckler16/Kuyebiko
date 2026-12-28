"""Contextual evidence requirements for risk policy 12.5.0."""

from dataclasses import dataclass

from kuyebiko.models.events import EventType

DOCUMENTS = frozenset(
    "doc docx xls xlsx ppt pptx pdf csv txt rtf odt ods jpg jpeg png".split()
)


@dataclass(frozen=True)
class Impact:
    signal: str
    extra_weight: int
    paths: int
    directories: int
    span_seconds: float
    reason: str


def impact(context, results, eligible):
    """Measure distinct files supported by the triggering evaluator itself."""
    destruction = "FS_DATA_DESTRUCTION"
    persistence = "FS_LOW_AND_SLOW_ACTIVITY"
    if destruction in eligible and "FS_DELETE_RATIO" in eligible:
        key = destruction
        window = context
        operation = EventType.DELETED
        minimum = 45
    elif persistence in eligible:
        key = persistence
        horizons = context.config.get("horizons", {})
        window = horizons.get("medium") or horizons.get("long") or context
        operation = EventType.MODIFIED
        minimum = 30
    else:
        return None
    if len(window.events) < minimum:
        return None
    ids = set(results[key].evidence_event_ids)
    paths = {}
    for event in window.events:
        if (
            event.event_id not in ids
            or event.is_directory
            or event.event_type != operation
        ):
            continue
        path = event.file_path.casefold()
        name = path.rpartition("/")[2]
        stem, _, extension = name.rpartition(".")
        if stem and extension in DOCUMENTS:
            paths.setdefault(path, event.monotonic_ns)
    if len(paths) < minimum or len(paths) < len(window.events) * 0.7:
        return None
    directories = len({p.rpartition("/")[0] for p in paths})
    if directories < 5:
        return None
    span = (max(paths.values()) - min(paths.values())) / 1e9
    if key == destruction:
        # Require separate write activity alongside large-scale removals.
        writes = {
            e.file_path.casefold()
            for e in window.events
            if not e.is_directory and e.event_type == EventType.MODIFIED
        }
        if len(writes - paths.keys()) < 5:
            return None
        return Impact(
            key, 60, len(paths), directories, span, "mass document loss with writes"
        )
    if span < 35:
        return None
    # A long pause followed by a burst is not a distributed rewrite.
    first = min(paths.values())
    buckets = {(t - first) // 10_000_000_000 for t in paths.values()}
    if len(buckets) < 4:
        return None
    return Impact(key, 75, len(paths), directories, span, "sustained document rewrites")
