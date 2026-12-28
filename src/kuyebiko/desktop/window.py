"""Qt client for an independently running Kuyebiko host."""

from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QCheckBox,
    QFileDialog,
    QHBoxLayout,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QSpinBox,
    QStackedWidget,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from kuyebiko.core.config import get_settings
from kuyebiko.desktop.service import (
    FEEDS,
    DesktopService,
    Preferences,
    Request,
    root_id,
)
from kuyebiko.desktop.simulation import ReplayPanel
from kuyebiko.desktop.widgets import (
    STYLE,
    Activity,
    Cases,
    Mark,
    button,
    combo,
    human,
    label,
    local,
    panel,
    row,
)
from kuyebiko.detection.risk import VERSION
from kuyebiko.models.incidents import IncidentStatus
from kuyebiko.storage.incidents import TRANSITIONS

PAGES = [
    "Overview",
    "Incidents",
    "Folders",
    "Agent health",
    "Settings",
    "Simulator",
    "Incident review",
]


def readout(name):
    text = QPlainTextEdit()
    text.setReadOnly(True)
    text.setAccessibleName(name)
    return text


def describe(data):
    signals = []
    for item in data["evaluations"]:
        d = item["decision"]
        signals.extend(
            [
                f"{local(item['recorded'])}    {human(item['outcome'])}    "
                f"Model {d['model_version']}",
                item["explanation"],
                f"Telemetry {d['telemetry_coverage']:.0%}    "
                f"Policy {d['policy_coverage']:.0%}    "
                f"Evidence {d['evidence_completeness']:.0%}    "
                f"Attribution {item['attribution']}",
                f"Omitted attributions {item['omitted']}    Evaluation {item['id']}",
            ]
        )
        for s in d["contributions"]:
            reason = s["excluded"] or s["rationale"]
            signals.append(
                f"{s['points']}/{s['weight']}    {s['signal_id']}    {reason}    "
                f"Observed {s['observed']}    Threshold {s['threshold']}"
            )
        signals.extend(d["limitations"] + [""])
    events = []
    for event in data["events"]:
        meta = event["metadata"] or {}
        attr = event["attribution"]
        process = (
            f"{attr['state']}  {attr['process']['image_name']}  "
            f"PID {attr['process']['pid']}"
            if attr
            else "No process attribution"
        )
        events.extend(
            [
                f"{local(event['seen'])}    {meta.get('event_type', event['state'])}"
                f"    {meta.get('source', '')}    {process}",
                (meta.get("old_path") or "")
                + (" → " if meta.get("old_path") else "")
                + meta.get("file_path", "Metadata unavailable"),
                f"{', '.join(event['signals'])}    Evaluation {event['evaluation']}",
                "",
            ]
        )
    gaps = [f"{local(g['recorded'])}    {', '.join(g['gaps'])}" for g in data["gaps"]]
    audit = [
        f"{local(a['at'])}    {a['actor']}    {human(a['action'])}    {a['note']}"
        for a in data["audit"]
    ]
    return [
        "\n".join(lines) or "No entries on this page."
        for lines in (signals, events, gaps, audit)
    ]


class Dashboard(QMainWindow):
    def __init__(self, service: DesktopService):
        super().__init__()
        self.service = service
        self.setWindowTitle("Kuyebiko  /  Ransomware behavior detection")
        self.resize(1230, 815)
        self.setMinimumSize(1080, 710)
        self.setStyleSheet(STYLE)
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.pending = deque()
        self.sample = None
        self.page = 0
        self.offset = self.detail_offset = 0
        self.key = None
        self.prefs = None
        self.last_id = None
        self.session = None
        self.current_state = "absent"
        self.last_check = None
        self.live_roots = []
        central = QWidget()
        self.setCentralWidget(central)
        layout = QHBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        rail = panel(layout, name="rail")
        rail.parentWidget().setFixedWidth(210)
        rail.addSpacing(10)
        row(rail, Mark(), label("Kuyebiko", "brand"), None)
        rail.addSpacing(26)
        self.nav = QButtonGroup(self)
        for i, title in enumerate(PAGES[:-1]):
            link = button(title, lambda _, n=i: self.go(n))
            link.setCheckable(True)
            link.setToolTip(f"Ctrl+{i + 1}")
            self.nav.addButton(link, i)
            rail.addWidget(link)
        rail.addStretch()
        rail.addWidget(label("LOCAL AGENT"))
        self.state = label("Connecting…", "heading")
        rail.addWidget(self.state)
        rail.addWidget(label("Closing this window\nleaves the agent running."))
        rail.addSpacing(8)
        rail.addWidget(
            label("v" + service.settings.app_version + "    •    Local only")
        )
        body = panel(layout, stretch=1, name="page")
        body.setContentsMargins(25, 22, 25, 20)
        self.title = label("", "title")
        self.refresh_button = button("Refresh", self.refresh)
        self.refresh_button.setShortcut(QKeySequence("F5"))
        row(body, self.title, None, self.refresh_button)
        self.notice = label("Connecting to local services…", "notice")
        self.notice.setWordWrap(True)
        body.addWidget(self.notice)
        self.stack = QStackedWidget()
        body.addWidget(self.stack, 1)
        for setup in [
            self.overview,
            self.incidents,
            self.folders,
            self.health,
            self.settings,
            self.simulator,
            self.review,
        ]:
            widget = QWidget()
            self.stack.addWidget(widget)
            box = QVBoxLayout(widget)
            box.setContentsMargins(0, 8, 0, 0)
            box.setSpacing(12)
            setup(box)
        self.back = QShortcut(QKeySequence("Alt+Left"), self)
        self.back.activated.connect(
            lambda: self.go(1) if self.page == 6 else self.go(0)
        )
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll)
        self.timer.start(60)
        self.pulse = QTimer(self)
        self.pulse.timeout.connect(self.beat)
        self.pulse.start(2500)
        self.periodic = QTimer(self)
        self.periodic.timeout.connect(self.update_overview)
        self.periodic.start(15000)
        self.ask("load", self.loaded)
        self.go(0)

    def ask(self, action, done, **args):
        if len(self.pending) >= 8:
            self.notice.setText("Busy. Wait for current requests to finish.")
            return
        if action in {"overview", "status", "start", "stop", "review"} and any(
            a == action for a, _, _ in self.pending
        ):
            return
        self.pending.append(
            (action, self.pool.submit(self.service.run, Request(action, args)), done)
        )

    def poll(self):
        while self.pending and self.pending[0][1].done():
            action, future, done = self.pending.popleft()
            try:
                done(future.result())
            except Exception as exc:
                if action == "status":
                    self.show_status(dict(state="disconnected"))
                    self.rate.setText("—")
                    self.start.setEnabled(False)
                    self.stop.setEnabled(False)
                if action == "overview":
                    self.ledger.setText("History unavailable")
                    self.recent.fill([])
                    self.total.setText("—")
                    self.gap_count.setText("—")
                if action == "search":
                    self.matches.fill([])
                self.notice.setText(f"{human(action)} failed · {str(exc)[:180]}")

    def keyPressEvent(self, event):
        index = event.key() - Qt.Key.Key_1
        if event.modifiers() == Qt.KeyboardModifier.ControlModifier and 0 <= index < 6:
            self.go(index)
            self.nav.button(index).setFocus()
            event.accept()
            return
        super().keyPressEvent(event)

    def closeEvent(self, event):
        for timer in (self.timer, self.periodic, self.pulse):
            timer.stop()
        self.replay.shutdown()
        self.pool.shutdown(wait=False, cancel_futures=True)
        super().closeEvent(event)

    def go(self, n):
        self.page = n
        self.nav.button(1 if n == 6 else n).setChecked(True)
        self.stack.setCurrentIndex(n)
        self.title.setText(PAGES[n])
        self.notice.setVisible(n != 5)
        self.refresh_button.setVisible(n != 5)
        self.refresh()

    def beat(self):
        if (
            self.last_check
            and self.current_state in {"healthy", "degraded"}
            and (datetime.now(UTC).timestamp() - self.last_check > 10)
        ):
            self.show_status(dict(state="stale", last_check=self.last_check))
        self.ask("status", self.show_status)

    def update_overview(self):
        self.ask("overview", self.show_overview)

    def refresh(self):
        if self.page == 5:
            return
        self.beat()
        if self.page == 1:
            self.search()
        elif self.page == 6:
            self.detail()
        else:
            self.update_overview()

    def simulator(self, box):
        self.replay = ReplayPanel()
        box.addWidget(self.replay)

    def overview(self, box):
        cards = row(box)
        fields = []
        for caption in (
            "Active incidents",
            "Watched roots",
            "Events / sec",
            "Gap windows",
        ):
            card = panel(cards, stretch=1)
            card.addWidget(label(caption, "muted"))
            value = label("—", "metric")
            card.addWidget(value)
            fields.append(value)
        self.total, self.watchers, self.rate, self.gap_count = fields
        mid = row(box)
        plot = panel(mid, stretch=3)
        row(
            plot,
            label("Event activity", "heading"),
            None,
            label("Latest 24 samples", "muted"),
        )
        self.chart = Activity()
        plot.addWidget(self.chart)
        info = panel(mid, stretch=2)
        info.addWidget(label("Monitoring", "heading"))
        self.heartbeat = label("No heartbeat", "muted")
        info.addWidget(self.heartbeat)
        self.ledger = label("Checking history…")
        info.addWidget(self.ledger)
        info.addWidget(button("Manage folders", lambda: self.go(2), True))
        row(
            box,
            label("Recent incidents", "heading"),
            None,
            button("View all", lambda: self.go(1)),
        )
        self.recent = Cases(self.open_case)
        box.addWidget(self.recent, 1)
        self.empty = label(
            "Double-click an incident or press Enter to review.", "muted"
        )
        box.addWidget(self.empty)

    def show_overview(self, data):
        self.total.setText(str(data["active"]))
        self.ledger.setText(data["database"])
        gaps = data["gaps"]
        self.gap_count.setText(str(gaps[0]["total"] if gaps else 0))
        self.gap_log.setPlainText(
            "\n".join(
                f"{local(g['recorded'])}   {g['root'][:10]}   {g['gaps']}" for g in gaps
            )
            or "No recorded incident gap windows."
        )
        records = data["recent"]
        self.recent.fill(records)
        self.empty.setText(
            "Double-click an incident or press Enter to review."
            if records
            else "No saved incidents. Check Agent health for monitoring status."
        )
        new = records[0]["id"] if records else ""
        if (
            self.last_id is not None
            and new
            and new != self.last_id
            and (self.prefs and self.prefs.notify)
        ):
            QApplication.alert(self)
            self.notice.setText(
                "Recent incident list changed. Review the latest activity."
            )
        self.last_id = new

    def show_status(self, data):
        state = data["state"]
        self.state.setText("Not started" if state == "absent" else human(state))
        self.current_state = state
        self.last_check = data.get("last_check")
        running = state in {"healthy", "degraded"}
        self.start.setEnabled(
            bool(self.prefs) and state in {"absent", "stopped", "failed", "stale"}
        )
        self.stop.setEnabled(running or state == "starting")
        if running and self.notice.text().startswith("First run"):
            self.notice.setText(
                "Local agent connected. Check Agent health for active roots."
            )
        details = data.get("details", {})
        self.watchers.setText(str(details.get("watchers", 0)) if running else "—")
        self.live_roots = details.get("roots", []) if running else []
        self.running.setText(
            f"{human(state)}   ·   Active roots  "
            + (", ".join(r[:10] for r in self.live_roots[:4]) or "—")
            + ("  (see Agent health for all)" if len(self.live_roots) > 4 else "")
        )
        self.heartbeat.setText("Last check   " + local(data.get("last_check")))
        if not running or self.session != data.get("session"):
            self.chart.samples.clear()
            self.sample = None
            self.rate.setText("—")
        self.session = data.get("session")
        if running:
            point = data["last_check"], details.get("processed", 0)
            if self.sample and point[0] > self.sample[0]:
                rate = max(0, (point[1] - self.sample[1]) / (point[0] - self.sample[0]))
                self.rate.setText(f"{rate:.1f}")
                self.chart.samples = (self.chart.samples + [rate])[-24:]
            self.sample = point
        self.chart.update()
        lines = [
            f"Agent    {human(state)}    {details.get('reason', '')}",
            self.heartbeat.text(),
            f"Last processed event    {local(details.get('last_observation'))}",
            f"Storage    {details.get('storage_error') or 'No reported error'}    "
            f"Dropped    {details.get('storage_dropped', '—')}",
            "Package    "
            + (
                "Verified at last check"
                if running and details.get("manifest_checked")
                else "No current verification"
            ),
            "",
            "Active root identifiers",
            *self.live_roots,
            "",
            "Optional sources",
        ]
        for name, s in details.get("sources", {}).items():
            lines.append(
                f"{name}    {s['health']}    Gaps {s['gaps']}    "
                f"Retries {s.get('retries', 0)}    {s.get('error') or ''}"
            )
        lines.extend(["", "Session history"])
        lines.extend(
            f"{local(r['at'])}    {r['state']}    {r['reason']}"
            for r in data.get("history", [])
        )
        scroll = self.health_text.verticalScrollBar()
        position = scroll.value()
        self.health_text.setPlainText("\n".join(lines))
        scroll.setValue(position)

    def incidents(self, box):
        self.filters = {}
        for title, values in [
            ("Severity", ["Critical", "High", "Medium", "Low", "Informational"]),
            ("Confidence", ["High", "Moderate", "Low", "Insufficient"]),
            ("Status", [human(x.value) for x in IncidentStatus]),
            ("Coverage", ["25% or more", "50% or more", "75% or more", "100%"]),
            ("Time", ["24 hours", "7 days", "30 days"]),
            ("Root", []),
        ]:
            self.filters[title] = combo(title, ["All " + title.lower(), *values])
        self.sort = combo("Sort", ["Newest", "Oldest", "Highest risk"])
        controls = list(self.filters.values())
        row(box, *controls[:4])
        row(
            box,
            *controls[4:],
            self.sort,
            None,
            button("Apply filters", self.apply_filters, True),
        )
        self.matches = Cases(self.open_case)
        box.addWidget(self.matches, 1)
        self.count = label()
        self.before = button("Previous", lambda: self.move_page(-1))
        self.after = button("Next", lambda: self.move_page(1))
        row(
            box,
            self.count,
            None,
            self.before,
            self.after,
            button("Review selected", self.selected, True),
        )

    def selected(self):
        selection = self.matches.selectedIndexes()
        if selection:
            self.open_case(self.matches.records[selection[0].row()]["id"])
        else:
            self.notice.setText("Select a row to review.")

    def move_page(self, direction):
        self.offset = max(0, self.offset + 30 * direction)
        self.search()

    def apply_filters(self):
        self.offset = 0
        self.search()

    def search(self):
        options = {"sort": self.sort.currentText()}
        for key, box in self.filters.items():
            index = box.currentIndex()
            if index <= 0:
                continue
            if key == "Root":
                options["root"] = box.currentData()
            elif key == "Coverage":
                options["coverage"] = index / 4
            elif key == "Time":
                options["since"] = (
                    datetime.now(UTC) - timedelta(days=[0, 1, 7, 30][index])
                ).isoformat()
            else:
                options[key.lower()] = box.currentText().lower().replace(" ", "_")
        self.ask("search", self.display_search, filters=options, offset=self.offset)

    def display_search(self, result):
        records, roots = result
        self.matches.fill(records)
        root = self.filters["Root"]
        selected = root.currentData()
        root.clear()
        root.addItem("All roots")
        for key in roots:
            root.addItem(key[:12], key)
        root.setCurrentIndex(max(0, root.findData(selected)))
        count = records[0]["matches"] if records else 0
        self.count.setText(
            f"{self.offset + 1}–{self.offset + len(records)} of {count}"
            if records
            else "No matching incidents"
        )
        self.before.setEnabled(self.offset > 0)
        self.after.setEnabled(self.offset + 30 < count)

    def folders(self, box):
        help_text = label(
            "Choose folders for the next agent session. Monitoring records "
            "relative paths and activity metadata locally. It cannot block changes or "
            "restore files. Stop and start the agent to apply edits.",
            "muted",
        )
        help_text.setWordWrap(True)
        box.addWidget(help_text)
        self.running = label()
        self.running.setWordWrap(True)
        box.addWidget(self.running)
        self.paths = QListWidget()
        self.paths.setAccessibleName("Folders for next session")
        box.addWidget(self.paths)
        row(
            box,
            button("Add folder", self.add_folder),
            button("Pause / resume", self.toggle),
            button("Remove", self.remove),
            None,
            button("Check access", self.check),
        )
        self.recursive = QCheckBox("Include subfolders in all active folders")
        box.addWidget(self.recursive)
        self.start = button("Start agent", self.begin, True)
        self.stop = button("Stop agent", self.halt)
        self.start.setEnabled(False)
        self.stop.setEnabled(False)
        row(box, button("Save setup", self.save), None, self.stop, self.start)

    def loaded(self, prefs):
        self.prefs = prefs
        self.recursive.setChecked(prefs.recursive)
        self.raw.setValue(prefs.raw)
        self.summaries.setValue(prefs.summaries)
        self.notify.setChecked(prefs.notify)
        for key, widget in self.feeds.items():
            widget.setChecked(key in prefs.feeds)
        self.render_paths()
        self.notice.setText(
            "Monitoring only   ·   Review activity alongside known workloads."
            if prefs.folders
            else "First run   ·   Choose folders and confirm Start agent to begin. "
            "No file contents are collected."
        )

    def render_paths(self):
        self.paths.clear()
        for name, enabled in self.prefs.folders.items():
            self.paths.addItem(
                ("Active" if enabled else "Paused")
                + "    "
                + root_id(name)[:10]
                + "    "
                + name
            )

    def add_folder(self):
        if not self.prefs:
            return
        name = QFileDialog.getExistingDirectory(self, "Choose a folder to monitor")
        if name and len(self.prefs.folders) >= 64:
            self.notice.setText("Remove a folder before adding another.")
            return
        if name:
            self.prefs.folders[str(Path(name))] = True
            self.render_paths()

    def toggle(self):
        index = self.paths.currentRow()
        if index >= 0:
            key = list(self.prefs.folders)[index]
            self.prefs.folders[key] = not self.prefs.folders[key]
            self.render_paths()
            self.paths.setCurrentRow(index)

    def remove(self):
        index = self.paths.currentRow()
        if index >= 0:
            del self.prefs.folders[list(self.prefs.folders)[index]]
            self.render_paths()

    def preferences(self):
        return Preferences(
            folders=dict(self.prefs.folders),
            recursive=self.recursive.isChecked(),
            feeds=[k for k, v in self.feeds.items() if v.isChecked()],
            raw=self.raw.value(),
            summaries=self.summaries.value(),
            notify=self.notify.isChecked(),
        )

    def save(self):
        if self.prefs:
            prefs = self.preferences()
            self.ask("save", self.notice.setText, prefs=prefs)
            self.prefs.notify = prefs.notify

    def check(self):
        if self.prefs:
            self.ask("check", self.notice.setText, prefs=self.preferences())

    def begin(self):
        prefs = self.preferences()
        enabled = [name for name, on in prefs.folders.items() if on]
        if not enabled:
            self.notice.setText("Add or resume a folder first.")
            return
        text = (
            f"Watch {len(enabled)} folder(s), subfolders "
            f"{'included' if prefs.recursive else 'excluded'}. "
            f"Optional feeds: {', '.join(prefs.feeds) or 'none'}. "
            "Save folder paths and incident metadata locally. "
            f"Expire raw metadata after {prefs.raw} days and closed cases after "
            f"{prefs.summaries} days. Cleanup applies to existing history. "
            "The agent continues after this window closes."
            + (
                " Stale heartbeat. The previous host must exit before startup."
                if self.current_state == "stale"
                else ""
            )
        )
        if (
            QMessageBox.question(self, "Start monitoring?", text)
            == QMessageBox.StandardButton.Yes
        ):
            self.notice.setText("Checking folders and starting the agent…")
            self.ask("start", self.notice.setText, prefs=prefs)
            self.prefs.notify = prefs.notify

    def halt(self):
        if QMessageBox.question(
            self,
            "Stop the local agent?",
            "Collection will stop for all monitored folders. Pending work will drain.",
        ) == (QMessageBox.StandardButton.Yes):
            self.ask("stop", self.notice.setText)

    def health(self, box):
        box.addWidget(label("Host and optional sources", "heading"))
        self.health_text = readout("Agent health")
        box.addWidget(self.health_text, 2)
        box.addWidget(label("Latest collection gaps", "heading"))
        self.gap_log = readout("Collection gaps")
        box.addWidget(self.gap_log, 1)

    def settings(self, box):
        storage = panel(box)
        storage.addWidget(label("Local retention", "heading"))
        location = label(str(self.service.path), "muted")
        location.setWordWrap(True)
        storage.addWidget(location)
        self.raw = QSpinBox()
        self.summaries = QSpinBox()
        for widget, name in [
            (self.raw, "Raw metadata"),
            (self.summaries, "Closed incidents"),
        ]:
            widget.setRange(1, 36500)
            widget.setSuffix(" days")
            widget.setAccessibleName(name)
            row(storage, label(name), None, widget)
        optional = panel(box)
        optional.addWidget(label("Optional Windows sources", "heading"))
        self.feeds = {}
        for key, title in FEEDS.items():
            self.feeds[key] = QCheckBox(title)
            optional.addWidget(self.feeds[key])
        optional.addWidget(
            label(
                "Uses existing permissions. Recovery commands are inspected "
                "in memory only.",
                "muted",
            )
        )
        self.notify = QCheckBox(
            "Flash this window when the most recent incident changes"
        )
        box.addWidget(self.notify)
        policy = label(
            f"Risk model {VERSION} opens cases from Medium severity. Live suppression "
            "is disabled. The unencrypted database and setup file stay on this device. "
            "Monitoring settings apply on the next start.",
            "muted",
        )
        policy.setWordWrap(True)
        box.addWidget(policy)
        row(box, None, button("Save settings", self.save, True))
        box.addStretch()

    def review(self, box):
        self.headline = label("", "heading")
        row(box, button("Back to incidents", lambda: self.go(1)), self.headline, None)
        self.identity = label("", "muted")
        self.identity.setWordWrap(True)
        self.identity.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        box.addWidget(self.identity)
        tabs = QTabWidget()
        self.readers = []
        for name in [
            "Decisions",
            "Evidence timeline",
            "Coverage gaps",
            "Review history",
        ]:
            widget = readout(name)
            self.readers.append(widget)
            tabs.addTab(widget, name)
        box.addWidget(tabs, 1)
        self.paging = label()
        self.prev_detail = button("Previous", lambda: self.shift(-1))
        self.next_detail = button("Next", lambda: self.shift(1))
        row(box, self.paging, None, self.prev_detail, self.next_detail)
        self.actor = QLineEdit()
        self.actor.setAccessibleName("Reviewer")
        self.actor.setPlaceholderText("Reviewer")
        self.actor.setMaximumWidth(150)
        self.actor.setMaxLength(128)
        self.note = QLineEdit()
        self.note.setPlaceholderText("Review note • avoid sensitive details")
        self.note.setAccessibleName("Review note")
        self.note.setMaxLength(2000)
        self.action = combo("Review action", [])
        self.action.setMinimumWidth(162)
        self.submit = button("Record review", self.record, True)
        row(box, self.actor, self.note, self.action, self.submit)
        tip = label(
            "Compare paths and timestamps with scheduled work. Check gaps before "
            "drawing conclusions. Preserve evidence and follow your response process.",
            "muted",
        )
        tip.setWordWrap(True)
        box.addWidget(tip)

    def open_case(self, key):
        self.key = key
        self.detail_offset = 0
        self.note.clear()
        self.go(6)

    def shift(self, step):
        self.detail_offset += step * 50
        self.detail()

    def detail(self):
        self.submit.setEnabled(False)
        self.next_detail.setEnabled(False)
        self.prev_detail.setEnabled(False)
        self.headline.setText("Loading…")
        self.identity.clear()
        for reader in self.readers:
            reader.clear()
        self.ask(
            "detail",
            self.display_detail,
            incident=self.key,
            offset=self.detail_offset,
            limit=50,
        )

    def display_detail(self, data):
        info = data["incident"]
        if info["id"] != self.key or data["offset"] != self.detail_offset:
            return
        self.headline.setText(
            f"{human(info['severity'])}    {info['score']}/100    "
            f"{human(info['confidence'])} confidence    •    {human(info['status'])}"
        )
        self.identity.setText(
            f"{local(info['first_seen'])}   –   {local(info['last_seen'])}"
            f"    Root {info['root'][:12]}    Case {info['id']}"
        )
        for widget, text in zip(self.readers, describe(data), strict=True):
            widget.setPlainText(text)
        self.paging.setText(
            f"Page {1 + self.detail_offset // 50}   ·   50 entries per tab"
        )
        self.prev_detail.setEnabled(self.detail_offset > 0)
        self.next_detail.setEnabled(data["more"])
        self.action.clear()
        self.action.addItem("Add note", None)
        for key in sorted(TRANSITIONS.get(info["status"], ())):
            self.action.addItem(human(key), key)
        self.submit.setEnabled(True)

    def record(self):
        actor = self.actor.text().strip()
        note = self.note.text().strip()
        status = self.action.currentData()
        if not actor or not (note or status):
            self.notice.setText("Enter a reviewer and either a note or a new status.")
            return
        if (
            status
            and QMessageBox.question(
                self, "Update case?", f"Record {human(status)} for this case?"
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        key = self.key

        def saved(message):
            self.notice.setText(message)
            if key == self.key:
                self.note.clear()
                self.detail()
            self.update_overview()

        self.ask("review", saved, incident=key, actor=actor, note=note, status=status)


def launch():
    app = QApplication.instance() or QApplication([])
    app.setStyle("Fusion")
    service = DesktopService(get_settings(), Path("integrity-manifest.json"))
    window = Dashboard(service)
    window.show()
    return app.exec()
