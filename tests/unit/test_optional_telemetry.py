from datetime import UTC, datetime, timedelta
from pathlib import PureWindowsPath
from uuid import UUID
from xml.sax.saxutils import escape

import pytest

from kuyebiko.application.runtime import Runtime
from kuyebiko.collectors.attribution import OptionalTelemetry
from kuyebiko.collectors.models import MonitoredRoot
from kuyebiko.collectors.observations import (
    NS,
    SOURCES,
    Feed,
    parse,
    subscription_spec,
    utilities,
)
from kuyebiko.detection.engine import DetectionEngine
from kuyebiko.models.events import FileEvent

NOW = datetime(2026, 1, 1, tzinfo=UTC)
ROOTS = [("root", PureWindowsPath("C:/Watch"), True)]
CLOCK = 20_000_000_000


def xml(feed=Feed.FILES, *, number=1, seconds=0, code=None, **extra):
    channel, provider, codes = SOURCES[feed]
    fields = dict(
        ProcessGuid=str(UUID(int=number)),
        ProcessId="123",
        Image=utilities()[0],
        TargetFilename=r"C:\Watch\document.txt",
    )
    fields.update(extra)
    data = "".join(f'<Data Name="{k}">{escape(v)}</Data>' for k, v in fields.items())
    return (
        f'<Event xmlns="{NS[1:-1]}"><System><Provider Name="{provider}"/>'
        f"<EventID>{code or codes[0]}</EventID><EventRecordID>{number}</EventRecordID>"
        f'<TimeCreated SystemTime="{(NOW + timedelta(seconds=seconds)).isoformat()}"/>'
        f"<Channel>{channel}</Channel></System><EventData>{data}</EventData></Event>"
    )


class Fake:
    def __init__(self):
        self.items = []
        self.closed = False
        self.denied = False

    def read(self, limit):
        if self.denied:
            raise PermissionError("denied")
        out, self.items = self.items[:limit], self.items[limit:]
        return out

    def close(self):
        self.closed = True


def setup(tmp_path, feed=Feed.FILES):
    reader = Fake()
    source = OptionalTelemetry([feed], factory=lambda *_: reader)
    source.start([MonitoredRoot(root_id="root", path=tmp_path)])
    return reader, source


def create(path="document.txt", root="root", t=CLOCK, action="created"):
    return FileEvent(
        root_id=root,
        file_path=path,
        event_type=action,
        source="windows_watcher",
        timestamp_utc=NOW,
        monotonic_ns=t,
    )


def test_disabled_by_default_and_replay_separation():
    source = OptionalTelemetry(
        factory=lambda *_: pytest.fail("unexpected subscription")
    )
    source.start([])
    assert all(s.health == "disabled" for s in source.status.values())
    source.close()
    with pytest.raises(ValueError):
        Runtime(replay=True, feeds=[Feed.FILES])


@pytest.mark.parametrize(
    "target", [r"C:\Watcher\a.txt", r"D:\Watch\a.txt", r"C:\Elsewhere\a.txt"]
)
def test_root_boundary(target):
    assert parse(Feed.FILES, xml(TargetFilename=target), ROOTS, NOW, CLOCK) is None


def test_nesting_and_nonrecursive():
    item = xml(TargetFilename=r"C:\Watch\child\a.txt")
    assert parse(Feed.FILES, item, [("root", ROOTS[0][1], False)], NOW, CLOCK) is None
    assert (
        parse(
            Feed.FILES,
            item,
            ROOTS + [("nested", ROOTS[0][1] / "child", True)],
            NOW,
            CLOCK,
        )
        is None
    )


@pytest.mark.parametrize(
    "bad",
    [
        xml(seconds=-11),
        xml(seconds=2),
        xml(code=1),
        xml(ProcessGuid=str(UUID(int=0))),
        xml(ProcessId="-1"),
        xml(TargetFilename=r"C:\Watch\..\other"),
        xml().replace("Microsoft-Windows-Sysmon", "other", 1),
        xml().replace("/Operational", "/Other"),
        "<!DOCTYPE x>",
    ],
)
def test_untrusted_record_rejected(bad):
    with pytest.raises(ValueError):
        parse(Feed.FILES, bad, ROOTS, NOW, CLOCK)


def test_identity_late_association_and_permission_loss(tmp_path):
    reader, source = setup(tmp_path)
    source.poll(now=NOW, clock=CLOCK)
    engine = DetectionEngine(attribution=source)
    event = create()
    before = engine.process_event(event)
    assert before.metadata["attribution_default"] == "unknown"
    row = xml(TargetFilename=str(tmp_path / "document.txt"))
    reader.items = [row, row]
    assert source.poll(now=NOW, clock=CLOCK + 100) == {"root"}
    after = engine.evaluate_root("root", CLOCK + 100)
    assert (
        after.outcome == before.outcome
        and after.confidence_score == before.confidence_score
    )
    assert after.telemetry_coverage == 0.25
    (link,) = after.metadata["attributions"]
    assert link["state"] == "correlated" and link["event_id"] == event.event_id
    assert link["process"]["pid"] == 123
    assert link["process"]["process_guid"] == str(UUID(int=1))
    assert not engine.process_event(create(root="other")).metadata["attributions"]
    reader.denied = True
    source.poll(now=NOW, clock=CLOCK + 200)
    lost = engine.evaluate_root("root", CLOCK + 200)
    assert lost.metadata["attribution_default"] == "unavailable"
    assert not lost.metadata["attributions"]
    assert reader.closed
    source.close()


@pytest.mark.parametrize(
    "case", ["reuse", "duplicate_path", "stale", "operation", "restart"]
)
def test_no_ambiguous_or_stale_links(tmp_path, case):
    reader, source = setup(tmp_path)
    target = str(tmp_path / "document.txt")
    reader.items = [
        xml(
            TargetFilename=target,
            seconds=-4 if case == "stale" else 0,
            code=26 if case == "operation" else 11,
        )
    ]
    if case == "reuse":
        reader.items.append(xml(number=2, TargetFilename=target))
    source.poll(now=NOW, clock=CLOCK)
    engine = DetectionEngine(attribution=source)
    if case == "duplicate_path":
        engine.process_event(create())
    if case == "restart":
        source.close()
        source.start([MonitoredRoot(root_id="root", path=tmp_path)])
        source.poll(now=NOW, clock=CLOCK)
    assert not engine.process_event(create()).metadata["attributions"]
    source.close()


def test_recovery_is_host_only_and_redacted(tmp_path):
    reader, source = setup(tmp_path, Feed.RECOVERY)
    image = utilities()[0]
    reader.items = [
        xml(Feed.RECOVERY, CommandLine=f'"{image}" delete shadows /example-private'),
        xml(Feed.RECOVERY, number=2, CommandLine="vssadmin list shadows"),
    ]
    assert not source.poll(now=NOW, clock=CLOCK)
    (host,) = source.drain_host()
    assert host.kind == "possible_recovery_interference"
    assert "private" not in host.model_dump_json()
    assert not source.drain_host()
    assert "Image" in subscription_spec(Feed.RECOVERY)[1]
    source.close()


@pytest.mark.parametrize("feed", [Feed.SYSTEM, Feed.SECURITY])
def test_host_channels_fail_closed(feed):
    record = parse(feed, xml(feed), [], NOW, CLOCK)
    assert record.kind == feed.value
    assert not hasattr(record, "root_id")
    with pytest.raises(ValueError):
        parse(
            feed,
            xml(feed).replace("Microsoft-Windows-Eventlog", "other"),
            [],
            NOW,
            CLOCK,
        )


def test_source_faults_are_isolated(tmp_path):
    def denied(*_):
        raise PermissionError("sensitive path")

    source = OptionalTelemetry([Feed.FILES], factory=denied)
    source.start([])
    assert source.status[Feed.FILES].health == "unavailable"
    assert "sensitive" not in str(source.snapshot())
    source.close()
    reader, source = setup(tmp_path)
    reader.items = ["broken"]
    source.poll(now=NOW, clock=CLOCK)
    assert source.status[Feed.FILES].rejected == 1
    assert source.status[Feed.FILES].health == "degraded"
    reader.items = [xml(number=i) for i in range(1, 130)]
    source.poll(now=NOW, clock=CLOCK)
    assert source.status[Feed.FILES].error == "backlog"
    source.poll(now=NOW, clock=CLOCK)
    assert source.status[Feed.FILES].health == "healthy"
    source.close()


def test_failed_reader_restarts_with_a_gap(tmp_path):
    reader, source = setup(tmp_path)
    reader.denied = True
    source.poll(now=NOW, clock=CLOCK)
    new = Fake()
    source.factory = lambda *_: new
    source.poll(now=NOW, clock=CLOCK + 31_000_000_000)
    assert source.status[Feed.FILES].health == "healthy"
    assert source.status[Feed.FILES].gaps == 1
    source.close()
    assert new.closed


def test_delayed_original_timestamp_rejected():
    with pytest.raises(ValueError):
        parse(Feed.FILES, xml(UtcTime="2025-12-31 23:59:00.000"), ROOTS, NOW, CLOCK)


def test_stale_poll_cannot_link(tmp_path):
    reader, source = setup(tmp_path)
    reader.items = [xml(TargetFilename=str(tmp_path / "document.txt"))]
    source.poll(now=NOW, clock=CLOCK)
    result = DetectionEngine(attribution=source).process_event(
        create(t=CLOCK + 3_000_000_000)
    )
    assert result.metadata["attribution_default"] == "unavailable"
    assert result.metadata["optional_sources"]["sysmon_files"]["health"] == "degraded"
    source.close()
