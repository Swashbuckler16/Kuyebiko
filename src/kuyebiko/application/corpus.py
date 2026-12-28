"""Phase 12 holdout v1. Labels are workload intent, independent of scores."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from random import Random

from kuyebiko.collectors.models import RawFileNotification
from kuyebiko.collectors.models import WindowsFileAction as Action

VERSION = "12.1"
SEEDS = (12107, 12211, 12323, 12437, 12547)
EPOCH = datetime(2025, 6, 1, tzinfo=UTC)


@dataclass(frozen=True)
class Workload:
    family: str
    label: str
    expected_band: str
    min_families: int


CASES = (
    Workload("compile", "benign", "below_high", 0),
    Workload("backup", "benign", "below_high", 0),
    Workload("sync", "benign", "below_high", 0),
    Workload("documents", "benign", "below_high", 0),
    Workload("install", "benign", "below_high", 0),
    Workload("cleanup", "benign", "below_high", 0),
    Workload("photo_export", "benign", "below_high", 0),
    Workload("distributed_change", "positive", "high_or_above", 3),
    Workload("staged_change", "positive", "critical", 4),
    Workload("mixed_loss", "positive", "high_or_above", 3),
    Workload("slow_rewrite", "positive", "high_or_above", 3),
    Workload("bulk_loss", "positive", "high_or_above", 3),
    Workload("migration", "ambiguous", "review", 0),
    Workload("gap", "fault", "at_most_low", 0),
    Workload("missing_source", "fault", "insufficient", 0),
)


def trace(case: Workload, seed: int) -> tuple[RawFileNotification, ...]:
    """One independently initialized virtual endpoint per family and seed."""
    name = case.family
    rng = Random(seed * 100 + CASES.index(case))
    dirs = rng.randint(6, 14)
    records = []
    clock = 1000

    def emit(action, path, delay):
        nonlocal clock
        clock += delay
        records.append(
            RawFileNotification(
                root_id="holdout",
                action=action,
                relative_path=path,
                observed_at=EPOCH + timedelta(milliseconds=clock),
                monotonic_ns=clock * 1_000_000,
                is_directory=False,
            )
        )

    def block(action, total, suffix, delay=12):
        for _ in range(total):
            stem = f"area{rng.randrange(dirs)}/item{len(records)}"
            emit(action, stem + suffix, rng.randint(delay, delay * 2))

    def pairs(total, mode):
        for i in range(total):
            stem = f"area{rng.randrange(dirs)}/entry{i}"
            ext = rng.choice([".csv", ".odt", ".png", ".pdf", ".xlsx"])
            emit(Action.RENAMED_OLD_NAME, stem + ext, rng.randint(10, 24))
            emit(
                Action.RENAMED_NEW_NAME,
                stem + ("-copy" + ext if mode == "sync" else ".new"),
                5,
            )

    n = rng.randint(22, 38)
    if name == "compile":
        block(Action.ADDED, n * 2, ".obj")
        block(Action.MODIFIED, n, ".pdb")
        block(Action.REMOVED, n // 2, ".tmp")
    elif name == "backup":
        block(Action.ADDED, n * 3, ".bak", 30)
        block(Action.REMOVED, n // 3, ".bak")
    elif name == "sync":
        block(Action.MODIFIED, n, ".txt")
        pairs(n * 2, "sync")
        block(Action.REMOVED, n // 4, ".tmp")
    elif name == "documents":
        block(Action.MODIFIED, n // 3, ".docx", 1050)
    elif name == "install":
        block(Action.ADDED, n * 3, ".dll")
        block(Action.MODIFIED, n // 2, ".ini")
    elif name == "cleanup":
        block(Action.REMOVED, n * 3, ".cache")
    elif name == "photo_export":
        block(Action.ADDED, n, ".jpg")
        pairs(n, "convert")
    elif name == "slow_rewrite":
        block(Action.MODIFIED, n * 2, ".odt", 850)
    elif name == "bulk_loss":
        block(Action.REMOVED, n * 3, ".pdf")
        block(Action.MODIFIED, n // 3, ".xlsx")
    elif name == "migration":
        block(Action.MODIFIED, n, ".csv")
        pairs(n * 2, "convert")
    else:
        if name in {"staged_change", "gap"}:
            block(Action.MODIFIED, 24, ".txt", 700)
            clock += 11000
        block(Action.MODIFIED, n, ".odt")
        pairs(n * 2 if name != "mixed_loss" else n, "convert")
        if name == "mixed_loss":
            block(Action.REMOVED, n, ".pdf")
        emit(Action.REMOVED, "WindowsImageBackup/catalog.wbcat", 15)
        if name != "distributed_change":
            emit(Action.REMOVED, "kuyebiko.db", 15)
    return tuple(records)
