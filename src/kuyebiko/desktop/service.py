"""Local desktop operations. Invoked serially outside the Qt event loop."""

import asyncio
import hashlib
import os
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from kuyebiko.application.agent import control
from kuyebiko.core.config import KuyebikoSettings
from kuyebiko.integrity.manifest import check
from kuyebiko.models.incidents import IncidentStatus
from kuyebiko.storage.database import Database
from kuyebiko.storage.incidents import IncidentStore

FEEDS = {
    "sysmon-files": "Sysmon file attribution",
    "recovery-context": "Recovery commands",
    "log-context": "Event log clearing",
}


class Preferences(BaseModel):
    model_config = ConfigDict(extra="forbid")
    folders: dict[str, bool] = Field(default_factory=dict, max_length=64)
    recursive: bool = False
    feeds: list[Literal["sysmon-files", "recovery-context", "log-context"]] = []
    raw: int = Field(default=14, ge=1, le=36500)
    summaries: int = Field(default=90, ge=1, le=36500)
    notify: bool = False


@dataclass(frozen=True)
class Request:
    action: Literal[
        "load",
        "status",
        "overview",
        "search",
        "detail",
        "review",
        "save",
        "check",
        "start",
        "stop",
    ]
    args: dict = field(default_factory=dict)


def root_id(path: str) -> str:
    return hashlib.sha256(path.encode()).hexdigest()


class DesktopService:
    def __init__(self, settings: KuyebikoSettings, manifest: Path):
        self.settings = settings
        self.path = settings.database_path.expanduser().resolve()
        self.config = self.path.with_name(self.path.name + ".desktop.json")
        self.manifest = manifest.resolve()
        self.child = None

    def validate(self, prefs: Preferences) -> list[str]:
        paths = []
        for name, enabled in prefs.folders.items():
            if not enabled:
                continue
            folder = Path(name)
            if not folder.is_absolute():
                raise ValueError("Select an absolute folder path")
            folder = folder.resolve(strict=True)
            if self.path.is_relative_to(folder):
                raise ValueError("Keep monitoring data outside watched folders")
            if any(folder.is_relative_to(p) or p.is_relative_to(folder) for p in paths):
                raise ValueError("Remove duplicate or overlapping folders")
            with os.scandir(folder):
                pass
            paths.append(folder)
        if not paths:
            raise ValueError("Select at least one active folder")
        check(self.manifest)
        return [str(p) for p in paths]

    def save(self, prefs: Preferences):
        self.config.parent.mkdir(parents=True, exist_ok=True)
        from tempfile import NamedTemporaryFile

        with NamedTemporaryFile(
            "w", dir=self.config.parent, encoding="utf8", delete=False
        ) as file:
            file.write(prefs.model_dump_json())
        os.replace(file.name, self.config)

    def start(self, prefs: Preferences):
        paths = self.validate(prefs)
        previous = control(self.path, "status")
        if previous["state"] not in {"absent", "stopped", "failed", "stale"}:
            raise ValueError("Check the existing agent and stop it before starting")
        self.save(prefs)
        env = os.environ | {
            "KUYEBIKO_DATABASE_PATH": str(self.path),
            "KUYEBIKO_RAW_EVENT_RETENTION_DAYS": str(prefs.raw),
            "KUYEBIKO_INCIDENT_RETENTION_DAYS": str(prefs.summaries),
        }
        args = [
            sys.executable,
            "-m",
            "kuyebiko.main",
            "monitor",
            "--agent",
            str(self.manifest),
        ]
        if prefs.recursive:
            args.append("--recursive")
        args.extend("--" + feed for feed in prefs.feeds)
        self.child = subprocess.Popen(
            [*args, *paths],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.DETACHED_PROCESS if os.name == "nt" else 0,
            start_new_session=os.name != "nt",
        )
        for _ in range(100):
            time.sleep(0.1)
            state = control(self.path, "status")
            if state.get("session") != previous.get("session") and state["state"] in (
                "healthy",
                "degraded",
            ):
                return "Agent started. Closing this window leaves it running."
            if self.child.poll() is not None:
                raise RuntimeError(
                    "Agent startup failed. Check folder access and health."
                )
        raise RuntimeError("Startup unconfirmed. Check agent status before retrying.")

    def run(self, request: Request):
        action, args = request.action, request.args
        if action == "load":
            if self.config.exists():
                return Preferences.model_validate_json(self.config.read_bytes())
            return Preferences(
                raw=self.settings.raw_event_retention_days,
                summaries=self.settings.incident_retention_days,
            )
        if action == "status":
            return control(self.path, "history")
        if action == "stop":
            if not control(self.path, "stop").get("stop_requested"):
                raise RuntimeError("No responsive agent to stop")
            return "Stop requested. Wait for Stopped before restarting."
        if action == "save":
            self.save(args["prefs"])
            return "Saved locally. Monitoring changes apply on the next start."
        if action == "check":
            paths = self.validate(args["prefs"])
            return f"Package verified. {len(paths)} folder(s) readable."
        if action == "start":
            return self.start(args["prefs"])
        if not self.path.exists():
            if action == "overview":
                return dict(
                    active=0, total=0, recent=[], gaps=[], database="No history yet"
                )
            if action == "search":
                return [], []
            raise FileNotFoundError("Incident history unavailable")
        return asyncio.run(self.query(request))

    async def query(self, request):
        db = Database(self.settings)
        store = IncidentStore(db)
        try:
            # The repository verifies the ledger in every read snapshot.
            # Avoid a migration write lock on each dashboard poll.
            async with db.engine.connect() as connection:
                version = (
                    await connection.exec_driver_sql("PRAGMA user_version")
                ).scalar_one()
            if version != 2:
                raise RuntimeError("Open history with the CLI to migrate before review")
            if request.action == "overview":
                return (await store.overview()) | {"database": "Ledger verified"}
            if request.action == "search":
                return await store.search(**request.args)
            if request.action == "review":
                args = request.args.copy()
                if args["status"]:
                    args["status"] = IncidentStatus(args["status"])
                await store.change(**args)
                return "Review recorded"
            return await store.timeline(**request.args)
        finally:
            await db.close()
