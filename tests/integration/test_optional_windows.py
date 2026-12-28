"""Use only disposable files and future-only subscriptions."""

import sys
import time

import pytest
from tests.unit.test_optional_telemetry import NOW, Fake, xml

from kuyebiko.application.runtime import Runtime
from kuyebiko.collectors.models import MonitoredRoot
from kuyebiko.collectors.observations import Feed

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows Event Log")


def test_system_subscription_lifecycle(tmp_path):
    runtime = Runtime(feeds=[Feed.SYSTEM])
    root = MonitoredRoot(root_id="local", path=tmp_path)
    runtime.start([root])
    try:
        runtime.flush()
        status = runtime.telemetry.status[Feed.SYSTEM]
        if status.health == "unavailable":
            assert status.error in (5, 15007)
        else:
            assert status.health == "healthy"
            assert status.last_poll_ns is not None
        assert runtime.pipeline.is_running
    finally:
        runtime.stop()
    assert runtime.telemetry.status[Feed.SYSTEM].health == "disabled"


def test_late_record_enriches_watcher_result(tmp_path):
    runtime = Runtime(feeds=[Feed.FILES])
    reader = Fake()
    runtime.telemetry.factory = lambda *_: reader
    results = []
    runtime.engine.add_listener(results.append)
    runtime.start([MonitoredRoot(root_id="local", path=tmp_path)])
    try:
        deadline = time.monotonic() + 4
        while not results and time.monotonic() < deadline:
            path = tmp_path / f"event-{time.monotonic_ns()}.txt"
            path.touch()
            time.sleep(0.05)
            runtime.flush()
        assert results
        context = runtime.engine.correlator.get_context("local")
        event = next(e for e in context.events if e.event_type == "created")
        row = xml(TargetFilename=str(tmp_path / event.file_path))
        reader.items = [row.replace(NOW.isoformat(), event.timestamp_utc.isoformat())]
        runtime.flush()
        assert results[-1].metadata["attributions"][0]["event_id"] == event.event_id
        assert results[-1].outcome == results[0].outcome
        reader.denied = True
        runtime.flush()
        assert results[-1].metadata["attribution_default"] == "unavailable"
        assert runtime.pipeline.is_running
    finally:
        runtime.stop()
    assert reader.closed


def test_native_pull_releases_handles_on_render_error():
    import ctypes

    from kuyebiko.collectors.windows.eventlog import Subscription

    reader = Subscription.__new__(Subscription)
    reader._sub = 42
    reader._signal = 23
    reader._more = False
    reader._wait = lambda *_: 0
    released = []
    reader._close = released.append
    reader._release = released.append

    def next_record(sub, limit, event, timeout, flags, count):
        event._obj.value = 71
        return True

    reader._next = next_record

    def render_error(*args):
        ctypes.set_last_error(5)
        return False

    reader._render = render_error
    with pytest.raises(OSError):
        reader.read(1)
    assert released[0].value == 71
    reader.close()
    reader.close()
    assert released[1:] == [42, 23]


def test_native_pull_renders_one_bounded_record():
    import ctypes

    from kuyebiko.collectors.windows.eventlog import Subscription

    reader = Subscription.__new__(Subscription)
    reader._sub = 42
    reader._signal = 23
    reader._more = False
    reader._wait = lambda *_: 0
    reader._close = lambda *_: True
    reader._next = lambda *_: True

    def render(ctx, event, flag, size, buffer, used, count):
        if not size:
            used._obj.value = 36
            ctypes.set_last_error(122)
            return False
        buffer.value = "<Event/>"
        return True

    reader._render = render
    assert reader.read(1) == ["<Event/>"]
    reader._wait = lambda *_: pytest.fail("pending batch must drain before waiting")

    def empty(*args):
        ctypes.set_last_error(259)
        return False

    reader._next = empty
    assert reader.read(1) == []
