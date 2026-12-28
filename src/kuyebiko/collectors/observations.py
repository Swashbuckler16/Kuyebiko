"""Minimal metadata projected from approved local event channels."""

import ntpath
import os
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import PureWindowsPath
from uuid import UUID
from xml.etree import ElementTree as ET

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from kuyebiko.detection.signals.recovery_inhibition import recovery_command
from kuyebiko.models.events import EventType

SYSMON = "Microsoft-Windows-Sysmon/Operational"
EVENTLOG = "Microsoft-Windows-Eventlog"
SYS_PROVIDER = "Microsoft-Windows-Sysmon"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


class Feed(StrEnum):
    FILES = "sysmon_files"
    RECOVERY = "sysmon_recovery"
    SECURITY = "security_clear"
    SYSTEM = "system_clear"


SOURCES = {
    Feed.FILES: (SYSMON, SYS_PROVIDER, (11, 26)),
    Feed.RECOVERY: (SYSMON, SYS_PROVIDER, (1,)),
    Feed.SECURITY: ("Security", EVENTLOG, (1102,)),
    Feed.SYSTEM: ("System", EVENTLOG, (104,)),
}


def utilities():
    folder = ntpath.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    return [
        ntpath.join(folder, name + ".exe")
        for name in ("vssadmin", "wbadmin", "bcdedit", r"wbem\wmic")
    ]


def subscription_spec(feed):
    channel, provider, codes = SOURCES[feed]
    ids = " or ".join(f"EventID={n}" for n in codes)
    system = f"System[Provider[@Name='{provider}'] and ({ids})]"
    if feed == Feed.RECOVERY:
        images = utilities()
        if any("'" in p for p in images):
            raise ValueError("Unsupported Windows path")
        condition = " or ".join(f"Data[@Name='Image']='{p}'" for p in images)
        return channel, f"*[{system} and EventData[{condition}]]"
    return channel, f"*[{system}]"


class Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    evidence_id: str
    timestamp: AwareDatetime
    observed_ns: int = Field(ge=0)


class ProcessIdentity(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    pid: int = Field(gt=0, le=0xFFFFFFFF)
    process_guid: UUID
    image_name: str = Field(min_length=1, max_length=260)


class Mutation(Record):
    root_id: str
    relative_path: str
    action: EventType
    process: ProcessIdentity


class HostObservation(Record):
    kind: str
    process: ProcessIdentity | None = None


def match_root(target, roots):
    path = PureWindowsPath(target)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("Invalid target")
    matches = []
    for root, base, recursive in roots:
        if path.is_relative_to(base):
            relative = path.relative_to(base)
            if relative.parts and (recursive or len(relative.parts) == 1):
                matches.append((root, relative.as_posix()))
    return matches[0] if len(matches) == 1 else None


def parse(feed, xml, roots, now, clock):
    """Reject malformed or misrouted records before projecting any evidence."""
    if len(xml) > 65536 or "<!" in xml:
        raise ValueError("Invalid XML envelope")
    event = ET.fromstring(xml)
    system = event.find(NS + "System")
    if event.tag != NS + "Event" or system is None:
        raise ValueError("Missing event header")
    channel, provider, codes = SOURCES[feed]
    code = int(system.findtext(NS + "EventID", ""))
    origin = system.find(NS + "Provider")
    if (
        origin is None
        or origin.get("Name") != provider
        or system.findtext(NS + "Channel") != channel
        or code not in codes
    ):
        raise ValueError("Mismatched event source")
    record = int(system.findtext(NS + "EventRecordID", ""))
    created = system.find(NS + "TimeCreated")
    if created is None or record < 1:
        raise ValueError("Invalid record header")
    timestamp = datetime.fromisoformat(created.get("SystemTime", ""))
    if timestamp.tzinfo is None:
        raise ValueError("Missing timezone")
    timestamp = timestamp.astimezone(UTC)
    if not -1 <= (now - timestamp).total_seconds() <= 10:
        raise ValueError("Outside observation interval")
    common = dict(
        evidence_id=f"{channel}:{record}", timestamp=timestamp, observed_ns=clock
    )
    if feed in (Feed.SYSTEM, Feed.SECURITY):
        return HostObservation(**common, kind=feed.value)
    fields = {}
    for item in event.findall(NS + "EventData/" + NS + "Data"):
        name = item.get("Name")
        if not name or name in fields:
            raise ValueError("Ambiguous event data")
        fields[name] = item.text or ""
    if "UtcTime" in fields:
        operation_time = datetime.fromisoformat(fields["UtcTime"])
        if operation_time.tzinfo is None:
            operation_time = operation_time.replace(tzinfo=UTC)
        if not -1 <= (now - operation_time).total_seconds() <= 10:
            raise ValueError("Late Sysmon observation")
        common["timestamp"] = operation_time.astimezone(UTC)
    image = fields["Image"]
    guid = UUID(fields["ProcessGuid"])
    if not guid.int or not ntpath.isabs(image):
        raise ValueError("Invalid process identity")
    identity = ProcessIdentity(
        pid=int(fields["ProcessId"]),
        process_guid=guid,
        image_name=ntpath.basename(image),
    )
    if feed == Feed.RECOVERY:
        if image.lower() not in {p.lower() for p in utilities()}:
            raise ValueError("Unexpected recovery image")
        if not recovery_command(identity.image_name, fields["CommandLine"]):
            return None
        return HostObservation(
            **common, kind="possible_recovery_interference", process=identity
        )
    match = match_root(fields["TargetFilename"], roots)
    if match is None:
        return None
    return Mutation(
        **common,
        root_id=match[0],
        relative_path=match[1],
        action=EventType.CREATED if code == 11 else EventType.DELETED,
        process=identity,
    )
