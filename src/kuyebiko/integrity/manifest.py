"""Compare the installed Python package with a separately trusted inventory."""

import hashlib
import json
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]


class ManifestMismatch(ValueError):
    """Package differs from the supplied inventory."""


def inventory(root: Path = PACKAGE) -> dict:
    files = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or path.is_junction():
            raise ValueError("Unexpected link in package")
        if path.suffix.lower() not in {".py", ".pyd", ".dll", ".exe"}:
            continue
        data = path.read_bytes()
        if path.suffix.lower() == ".py":
            data = data.replace(b"\r\n", b"\n")
        files[path.relative_to(root).as_posix()] = hashlib.sha256(data).hexdigest()
    if not files:
        raise ValueError("Empty package inventory")
    return {"format": 1, "algorithm": "sha256", "files": files}


def check(path: Path, root: Path = PACKAGE) -> None:
    expected = json.loads(path.read_text(encoding="utf8"))
    actual = inventory(root)
    if expected != actual:
        if not isinstance(expected, dict) or not isinstance(
            expected.get("files"), dict
        ):
            raise ValueError("Invalid package manifest")
        old, new = expected["files"], actual["files"]
        changed = sorted(k for k in old.keys() | new.keys() if old.get(k) != new.get(k))
        raise ManifestMismatch(f"Package manifest mismatch: {changed[:10]}")
