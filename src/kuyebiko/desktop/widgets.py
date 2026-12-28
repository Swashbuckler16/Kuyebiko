"""Presentation components shared by the local investigation views."""

from datetime import UTC, datetime

from PySide6.QtCore import QPointF, Qt
from PySide6.QtGui import QColor, QLinearGradient, QPainter, QPen, QPolygonF
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

STYLE = """
QWidget {font: 10pt "Segoe UI";color:#20354a;}
QMainWindow,QWidget#page {background:#f3f6fa;}
QFrame#rail {background:#122338;}
#rail QLabel {color:#b8cadc;}
#rail QLabel#brand {color:white;font-size:17pt;font-weight:700;}
#rail QPushButton {color:#d0dceb;background:transparent;border:none;
 padding:12px;text-align:left;}
#rail QPushButton:checked {background:#22465b;color:#84f0d4;font-weight:600;}
#rail QPushButton:hover {background:#294058;}
QFrame#panel {background:white;border:1px solid #dce4ed;border-radius:12px;}
QLabel#title {font-size:20pt;font-weight:700;}
QLabel#heading {font-size:12pt;font-weight:600;}
QLabel#metric {font-size:17pt;font-weight:700;}
QLabel#muted {color:#546980;}
QLabel#notice {background:#e1f2f1;color:#145655;padding:8px;border-radius:6px;}
QPushButton,QComboBox,QLineEdit,QSpinBox {background:white;
 border:1px solid #ccd7e2;border-radius:6px;padding:7px 10px;}
QPushButton {font-weight:600;}
QPushButton:hover {background:#e5f2f4;}
QPushButton#primary {background:#08756d;color:white;border-color:#08756d;}
QPushButton#primary:hover {background:#095f5b;}
QPushButton:disabled {color:#8191a0;background:#edf1f5;border-color:#dde4ec;}
QPushButton:focus,QComboBox:focus,QLineEdit:focus,QSpinBox:focus,
#rail QPushButton:focus,QTableWidget:focus {border:2px solid #3887cb;}
QTableWidget,QListWidget,QPlainTextEdit {background:white;
 border:1px solid #dce4ed;border-radius:7px;selection-background-color:#daf0f0;
 selection-color:#153851;}
QTableWidget::item {padding:4px;border-bottom:1px solid #edf0f5;}
QTableWidget::item:hover {background:#eff7fa;}
QHeaderView::section {background:#eaf0f6;color:#425970;border:0;
 font-weight:600;padding:9px 5px;text-align:left;}
QTabWidget::pane {border:0;}
QTabBar::tab {padding:10px 16px;background:#e4eaf1;color:#294058;}
QTabBar::tab:selected {background:white;color:#076c65;border-bottom:3px solid #08756d;}
QCheckBox {spacing:8px;}
QCheckBox::indicator {width:16px;height:16px;border:1px solid #677e90;
 background:white;border-radius:3px;}
QCheckBox::indicator:checked {background:#08756d;border:3px double white;}
QCheckBox:focus {color:#005eb0;}
QListWidget,QPlainTextEdit,QComboBox QAbstractItemView {background:white;color:#20354a;}
QListWidget::item {padding:9px;}
QListWidget::item:selected {background:#daf0f0;color:#153851;}
"""


def label(text="", name=""):
    item = QLabel()
    item.setTextFormat(Qt.TextFormat.PlainText)
    item.setText(text)
    item.setObjectName(name)
    return item


def button(text, slot, primary=False):
    item = QPushButton(text)
    item.clicked.connect(slot)
    if primary:
        item.setObjectName("primary")
    return item


def combo(title, items):
    box = QComboBox()
    box.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
    box.setAccessibleName(title)
    box.addItems(items)
    return box


def panel(parent, horizontal=False, stretch=0, name="panel"):
    frame = QFrame()
    frame.setObjectName(name)
    layout = (QHBoxLayout if horizontal else QVBoxLayout)(frame)
    layout.setContentsMargins(16, 14, 16, 14)
    layout.setSpacing(9)
    parent.addWidget(frame, stretch)
    return layout


def row(parent, *widgets):
    layout = QHBoxLayout()
    parent.addLayout(layout)
    for widget in widgets:
        if widget is None:
            layout.addStretch()
        else:
            layout.addWidget(widget)
    return layout


def local(value):
    if not value:
        return "—"
    dt = (
        datetime.fromisoformat(value)
        if isinstance(value, str)
        else datetime.fromtimestamp(value, UTC)
    )
    try:
        return dt.astimezone().strftime("%d %b %Y  %H:%M:%S")
    except (OSError, OverflowError):
        return dt.strftime("%d %b %Y  %H:%M:%S UTC")


def human(text):
    return str(text).replace("_", " ").capitalize()


class Mark(QWidget):
    def __init__(self):
        super().__init__()
        self.setFixedSize(36, 36)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        for color, points in [
            ("#7ce9d2", [(2, 3), (17, 13), (17, 32), (4, 19)]),
            ("#32b7ad", [(34, 3), (19, 13), (19, 32), (32, 19)]),
            ("#f3ca78", [(10, 2), (26, 2), (18, 9)]),
        ]:
            p.setBrush(QColor(color))
            p.drawPolygon(QPolygonF([QPointF(*pt) for pt in points]))
        p.end()


class Activity(QWidget):
    def __init__(self):
        super().__init__()
        self.samples = []
        self.setMinimumHeight(90)
        self.setAccessibleName("Processed events per second")

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width() - 5, self.height() - 14
        p.setPen(QColor("#e0e8ef"))
        for i in range(4):
            y = 5 + int(h * i / 3)
            p.drawLine(2, y, w, y)
        if len(self.samples) < 2:
            p.setPen(QColor("#546980"))
            p.drawText(
                self.rect(), Qt.AlignmentFlag.AlignCenter, "Waiting for agent samples"
            )
        else:
            scale = max(1, max(self.samples))
            pts = [
                QPointF(
                    2 + (w - 2) * i / (len(self.samples) - 1), 5 + h - v * h / scale
                )
                for i, v in enumerate(self.samples)
            ]
            gradient = QLinearGradient(0, 0, 0, h)
            gradient.setColorAt(0, QColor("#85ddd1"))
            gradient.setColorAt(1, QColor("#edf9f7"))
            p.setBrush(gradient)
            p.setPen(Qt.PenStyle.NoPen)
            p.drawPolygon(QPolygonF(pts + [QPointF(w, h + 5), QPointF(2, h + 5)]))
            p.setPen(QPen(QColor("#08756d"), 2.5))
            p.drawPolyline(QPolygonF(pts))
        p.end()


class Cases(QTableWidget):
    def __init__(self, activate):
        super().__init__(0, 7)
        self.setAccessibleName("Incident list")
        self.setHorizontalHeaderLabels(
            [
                "Last seen",
                "Root",
                "Severity",
                "Risk",
                "Confidence",
                "Coverage",
                "Status",
            ]
        )
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setShowGrid(False)
        self.verticalHeader().hide()
        self.verticalHeader().setDefaultSectionSize(38)
        header = self.horizontalHeader()
        header.setDefaultAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )
        header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        for i, width in [(0, 179), (3, 58), (5, 92), (6, 126)]:
            header.setSectionResizeMode(i, QHeaderView.ResizeMode.Fixed)
            self.setColumnWidth(i, width)
        self.cellActivated.connect(lambda i, _: activate(self.records[i]["id"]))
        self.records = []

    def fill(self, records):
        selected = self.currentRow()
        prior = self.records[selected]["id"] if selected >= 0 else None
        self.records = records
        self.setRowCount(len(records))
        self.clearSelection()
        for i, r in enumerate(records):
            for j, value in enumerate(
                [
                    local(r["last_seen"]),
                    r["root"][:10],
                    human(r["severity"]),
                    str(r["score"]),
                    human(r["confidence"]),
                    f"{r['coverage']:.0%}",
                    human(r["status"]),
                ]
            ):
                cell = QTableWidgetItem(value)
                cell.setToolTip(r["root"] if j == 1 else value)
                if j == 2:
                    cell.setForeground(
                        QColor(
                            {
                                "critical": "#ad2748",
                                "high": "#ac451d",
                                "medium": "#8a5a00",
                            }.get(r["severity"], "#405671")
                        )
                    )
                    font = cell.font()
                    font.setBold(True)
                    cell.setFont(font)
                self.setItem(i, j, cell)
            if r["id"] == prior:
                self.selectRow(i)
