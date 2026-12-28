"""Frozen 12.5 generalization checks, separate from the Phase 12 calibration set."""

from datetime import timedelta
from random import Random

from kuyebiko.application.corpus import EPOCH, Workload
from kuyebiko.collectors.models import RawFileNotification
from kuyebiko.collectors.models import WindowsFileAction as A

VERSION = "12.5"
SEEDS = (58001, 58013, 58027, 58033, 58049)
CASES = (
    Workload("package_refresh", "benign", "below_high", 0),
    Workload("mirror_copy", "benign", "below_high", 0),
    Workload("save_loop", "benign", "below_high", 0),
    Workload("cache_rotation", "benign", "below_high", 0),
    Workload("image_conversion", "benign", "below_high", 0),
    Workload("archive_prune", "benign", "below_high", 0),
    Workload("catalog_update", "benign", "below_high", 0),
    Workload("document_wave", "positive", "high_or_above", 1),
    Workload("distributed_purge", "positive", "high_or_above", 1),
    Workload("interleaved_loss", "positive", "high_or_above", 3),
    Workload("rename_wave", "positive", "high_or_above", 3),
    Workload("bulk_document_edit", "ambiguous", "review", 0),
    Workload("gap", "fault", "at_most_low", 0),
    Workload("missing_source", "fault", "insufficient", 0),
)


def trace(case, seed):
    rng = Random(seed + 1009 * CASES.index(case))
    name = case.family
    count = rng.randint(54, 78)
    clock = 500
    records = []

    def add(action, path, interval=18):
        nonlocal clock
        clock += rng.randint(interval, interval + 10)
        records.append(
            RawFileNotification(
                root_id="validation",
                relative_path=path,
                action=action,
                monotonic_ns=clock * 1000000,
                observed_at=EPOCH + timedelta(milliseconds=clock),
            )
        )

    for i in range(count):
        folder = f"dept{rng.randrange(4)}/project{rng.randrange(5)}"
        base = f"{folder}/record{i}"
        doc = base + rng.choice([".docx", ".pptx", ".csv", ".jpg"])
        if name == "package_refresh":
            add(A.ADDED, base + ".lib")
            add(A.MODIFIED, base + ".ini")
        elif name == "mirror_copy":
            add(A.ADDED, doc)
            if i % 4 == 0:
                add(A.REMOVED, base + ".tmp")
        elif name == "save_loop":
            add(A.MODIFIED, f"work/log{i % 4}.docx", 800)
        elif name in {"cache_rotation", "archive_prune"}:
            add(A.REMOVED, base + (".tmp" if name == "cache_rotation" else ".zip"))
        elif name == "image_conversion":
            add(A.ADDED, base + ".png")
            add(A.RENAMED_OLD_NAME, base + ".png")
            add(A.RENAMED_NEW_NAME, base + ".webp")
        elif name == "catalog_update":
            add(A.MODIFIED, base + ".idx", 900)
        elif name in {"document_wave", "bulk_document_edit"}:
            add(
                A.MODIFIED,
                doc if name == "document_wave" else base + ".docx",
                rng.randint(600, 1600),
            )
        elif name == "distributed_purge":
            add(A.REMOVED, doc)
            if i % 6 == 0:
                add(A.MODIFIED, base + ".pdf")
        else:
            if i % 2 == 0:
                add(A.MODIFIED, base + ".odt")
            add(A.RENAMED_OLD_NAME, doc)
            add(A.RENAMED_NEW_NAME, base + ".converted")
            if name == "interleaved_loss" and i % 2 == 1:
                add(A.REMOVED, base + ".pdf")
    if name in {"interleaved_loss", "rename_wave", "gap", "missing_source"}:
        add(A.REMOVED, "WindowsImageBackup/set.vss")
        add(A.REMOVED, "kuyebiko.log")
    return tuple(records)
