"""Exercise Qt without displaying windows or accessing the operator's store."""

import asyncio
import sys
import time
from pathlib import Path

import pytest
from tests.integration.test_incident_store import sample
from tests.unit.test_database import create_test_database

from kuyebiko.desktop.service import DesktopService, Preferences, Request
from kuyebiko.storage.incidents import IncidentStore


@pytest.fixture
def service(tmp_path):
    return DesktopService(
        create_test_database(tmp_path).settings,
        Path(__file__).resolve().parents[2] / "integrity-manifest.json",
    )


@pytest.fixture
def populated(service, tmp_path):
    async def setup():
        db = create_test_database(tmp_path)
        try:
            await db.initialize()
            res, ctx = sample()
            await IncidentStore(db).record(res, ctx)
        finally:
            await db.close()

    asyncio.run(setup())
    return service


def test_folder_setup_and_privacy(service, tmp_path):
    watched = tmp_path / "selected"
    child = watched / "nested"
    child.mkdir(parents=True)
    prefs = Preferences(
        folders={str(watched): True, str(child): False},
        recursive=True,
        raw=3,
        summaries=10,
        feeds=["sysmon-files"],
    )
    assert service.validate(prefs) == [str(watched.resolve())]
    service.save(prefs)
    assert service.run(Request("load")) == prefs
    assert not service.path.exists()
    for invalid in (
        {str(tmp_path): True},
        {str(watched): True, str(child): True},
        {"relative": True},
        {str(child): False},
    ):
        with pytest.raises(ValueError):
            service.validate(Preferences(folders=invalid))
    with pytest.raises(FileNotFoundError):
        service.validate(Preferences(folders={str(tmp_path / "missing"): True}))


def test_search_before_paging(populated):
    def search(offset=0, **filters):
        return populated.run(Request("search", dict(filters=filters, offset=offset)))[0]

    assert (
        search(
            severity="critical",
            confidence="high",
            root="r",
            coverage=0.25,
            status="open",
            sort="Highest risk",
        )[0]["score"]
        == 80
    )
    for filters in [
        dict(severity="medium"),
        dict(confidence="low"),
        dict(root="s"),
        dict(coverage=0.75),
        dict(status="resolved"),
        dict(since="2999"),
    ]:
        assert not search(**filters)
    assert not search(offset=1)
    assert populated.run(Request("overview"))["active"] == 1


@pytest.fixture(scope="module")
def app():
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    instance = QApplication.instance() or QApplication([])
    instance.setStyle("Fusion")
    return instance


def settle(w):
    from PySide6.QtWidgets import QApplication

    deadline = time.monotonic() + 10
    while w.pending and time.monotonic() < deadline:
        QApplication.processEvents()
        time.sleep(0.01)
    assert not w.pending
    QApplication.processEvents()


@pytest.fixture
def window(app):
    from PySide6.QtCore import Qt

    from kuyebiko.desktop.window import Dashboard

    windows = []

    def make(service):
        w = Dashboard(service)
        windows.append(w)
        w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        w.show()
        settle(w)
        return w

    yield make
    for w in windows:
        w.close()


def test_desktop_investigation_and_review(window, populated, monkeypatch):
    from PySide6.QtWidgets import QMessageBox

    w = window(populated)
    assert w.recent.rowCount() == 1 and w.total.text() == "1", w.notice.text()
    w.go(1)
    settle(w)
    w.filters["Severity"].setCurrentText("Medium")
    w.apply_filters()
    settle(w)
    assert w.matches.rowCount() == 0
    w.filters["Severity"].setCurrentIndex(0)
    w.apply_filters()
    settle(w)
    w.matches.selectRow(0)
    w.selected()
    settle(w)
    assert "Critical" in w.headline.text(), w.notice.text()
    assert "FS_BURST_WRITE" in w.readers[0].toPlainText()
    assert "Evaluation" in w.readers[1].toPlainText()
    assert w.next_detail.isEnabled()
    w.shift(1)
    settle(w)
    assert w.prev_detail.isEnabled()
    w.shift(-1)
    settle(w)
    w.record()
    assert "reviewer" in w.notice.text()
    w.actor.setText("tester")
    w.note.setText("manual inspection")
    w.action.setCurrentText("Resolved")
    monkeypatch.setattr(
        QMessageBox, "question", lambda *args: QMessageBox.StandardButton.Yes
    )
    w.record()
    settle(w)
    assert "manual inspection" in w.readers[3].toPlainText()
    assert w.total.text() == "0" and w.action.count() == 1


def test_setup_and_heartbeat(window, service, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QFileDialog

    w = window(service)
    assert "First run" in w.notice.text()
    w.go(2)
    folder = tmp_path / "folder"
    folder.mkdir()
    monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *args: str(folder))
    w.add_folder()
    w.paths.setCurrentRow(0)
    w.toggle()
    w.begin()
    assert "resume" in w.notice.text()
    w.toggle()
    w.recursive.setChecked(True)
    w.save()
    settle(w)
    assert service.run(Request("load")).recursive
    w.remove()
    assert w.paths.count() == 0
    for count in [0, 4, 12]:
        w.show_status(
            dict(
                session="a",
                state="healthy",
                last_check=100 + count / 2,
                details=dict(processed=count, watchers=1, roots=["r"]),
            )
        )
    assert "First run" not in w.notice.text()
    assert w.rate.text() == "2.0"
    assert w.chart.samples == [2, 2]
    assert not w.chart.grab().isNull()
    w.show_status(dict(session="a", state="stale"))
    assert not w.chart.samples and w.state.text() == "Stale"
    assert w.rate.text() == "—"
    w.show_status(dict(session="b", state="healthy", last_check=150, details={}))
    assert not w.chart.samples

    def failed(req):
        raise OSError("offline")

    monkeypatch.setattr(service, "run", failed)
    w.refresh()
    settle(w)
    assert "offline" in w.notice.text() and w.state.text() == "Disconnected"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows host")
def test_desktop_host_survives_close(window, service, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QMessageBox

    monkeypatch.setattr(
        QMessageBox, "question", lambda *a: QMessageBox.StandardButton.Yes
    )
    folder = tmp_path / "watched"
    folder.mkdir()
    w = window(service)
    try:
        w.prefs.folders[str(folder)] = True
        w.go(2)
        w.check()
        settle(w)
        assert "readable" in w.notice.text()
        w.begin()
        settle(w)
        assert "Agent started" in w.notice.text(), w.notice.text()
        w.close()
        data = service.run(Request("status"))
        assert data["state"] == "healthy" and len(data["details"]["roots"]) == 1
        with pytest.raises(ValueError):
            service.start(Preferences(folders={str(folder): True}))
    finally:
        if service.child is not None and service.child.poll() is None:
            service.run(Request("stop"))
            assert service.child.wait(timeout=20) == 0
    assert service.run(Request("status"))["state"] == "stopped"


def test_keyboard_and_consent(window, service, monkeypatch, tmp_path):
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QMessageBox

    w = window(service)
    w.nav.button(0).setFocus()
    QTest.keyClick(w.nav.button(0), Qt.Key.Key_3, Qt.KeyboardModifier.ControlModifier)
    settle(w)
    assert w.page == 2
    w.prefs.folders[str(tmp_path)] = True
    monkeypatch.setattr(
        QMessageBox, "question", lambda *a: QMessageBox.StandardButton.No
    )
    w.begin()
    assert service.child is None and not service.config.exists()


def test_tampered_ledger_fails_visibly(window, populated):
    import sqlite3
    from contextlib import closing

    with closing(sqlite3.connect(populated.path)) as conn, conn:
        conn.execute("UPDATE audit SET note='untrusted'")
    w = window(populated)
    assert w.ledger.text() == "History unavailable"
    assert "mismatch" in w.notice.text()
    assert w.total.text() != "0" and not w.recent.records


def test_desktop_entry_point(app, service, monkeypatch):
    from PySide6.QtCore import Qt

    from kuyebiko import main
    from kuyebiko.desktop import window

    monkeypatch.setattr(window, "get_settings", lambda: service.settings)

    def check_launch(w):
        w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        settle(w)
        assert w.page == 0 and w.current_state == "absent"
        w.close()

    monkeypatch.setattr(window.Dashboard, "show", check_launch)
    monkeypatch.setattr(window.QApplication, "exec", lambda self: 0)
    monkeypatch.setattr(sys, "argv", ["kuyebiko", "desktop"])
    assert main.main() == 0


def test_simulator_stays_separate(window, service, app, monkeypatch):
    from kuyebiko.desktop import simulation

    w = window(service)
    w.go(5)
    panel = w.replay

    def wait_for_report():
        deadline = time.monotonic() + 8
        while panel.job is not None and time.monotonic() < deadline:
            app.processEvents()
            time.sleep(0.01)
        assert panel.start.isEnabled()

    panel.start.click()
    assert not panel.start.isEnabled()
    panel.cancel.click()
    wait_for_report()
    assert "cancelled" in panel.heading.text()
    panel.start.click()
    wait_for_report()
    assert "Simulated High" in panel.heading.text()
    assert "64/100" in panel.output.toPlainText()
    assert not service.path.exists() and not w.recent.records

    def failed(*args, **kwargs):
        raise OSError("private detail")

    monkeypatch.setattr(simulation, "simulate", failed)
    panel.start.click()
    wait_for_report()
    assert "failed" in panel.heading.text()
    assert "private detail" not in panel.output.toPlainText()
    assert not service.path.exists()
