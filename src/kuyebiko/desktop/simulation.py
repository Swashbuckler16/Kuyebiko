"""Isolated replay controls. This panel has no agent or storage service."""

from concurrent.futures import ThreadPoolExecutor
from threading import Event

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QPlainTextEdit,
    QProgressBar,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from kuyebiko.application.simulator import SCENARIOS, Simulation, simulate
from kuyebiko.desktop.widgets import button, combo, human, label, panel, row


class ReplayPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.worker = ThreadPoolExecutor(max_workers=1)
        self.stop = Event()
        self.job = None
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.finish)
        box = QVBoxLayout(self)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(12)
        box.addWidget(
            label(
                "SIMULATION    /    In-memory metadata only. No files changed "
                "and no incidents saved.",
                "notice",
            )
        )
        controls = panel(box)
        self.choice = combo(
            "Synthetic scenario", [case.title for case in SCENARIOS.values()]
        )
        self.choice.setCurrentIndex(list(SCENARIOS).index("mixed"))
        self.seed = QSpinBox()
        self.seed.setRange(0, 2147483647)
        self.seed.setAccessibleName("Simulation seed")
        self.seed.setValue(17)
        self.start = button("Run simulation", self.begin, True)
        self.cancel = button("Cancel", self.stop_run)
        self.cancel.setEnabled(False)
        row(
            controls,
            label("Scenario"),
            self.choice,
            None,
            label("Seed"),
            self.seed,
            self.cancel,
            self.start,
        )
        self.description = label("", "muted")
        self.description.setWordWrap(True)
        controls.addWidget(self.description)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setMaximumHeight(5)
        self.progress.hide()
        controls.addWidget(self.progress)
        self.heading = label("", "heading")
        box.addWidget(self.heading)
        self.output = QPlainTextEdit()
        self.output.setAccessibleName("Synthetic replay report")
        self.output.setReadOnly(True)
        box.addWidget(self.output, 1)
        self.choice.currentIndexChanged.connect(self.preview)
        self.seed.valueChanged.connect(self.preview)
        self.preview()

    def preview(self):
        self.key = list(SCENARIOS)[self.choice.currentIndex()]
        case = SCENARIOS[self.key]
        self.description.setText(case.description)
        self.heading.setText(
            f"{human(case.label)} scenario    •    "
            f"Expected severity {human(case.expected)}"
        )
        self.output.setPlainText(
            "Run the scenario to see the detector response.\n\n"
            "Compare Sustained activity with Collection gap using the same seed "
            "to see how missing observations affect confidence and severity."
        )

    def begin(self):
        if self.job is not None:
            return
        self.stop.clear()
        spec = Simulation(scenario=self.key, seed=self.seed.value())
        self.busy(True)
        self.heading.setText("Replaying synthetic notifications…")
        self.output.clear()
        self.job = self.worker.submit(simulate, spec, self.stop, paced=True)
        self.timer.start(50)

    def busy(self, value):
        self.progress.setVisible(value)
        self.cancel.setEnabled(value)
        for widget in (self.choice, self.seed, self.start):
            widget.setEnabled(not value)

    def stop_run(self):
        self.stop.set()
        self.cancel.setEnabled(False)
        self.heading.setText("Draining replay queue…")

    def shutdown(self):
        self.timer.stop()
        self.stop.set()
        self.worker.shutdown(wait=False, cancel_futures=True)

    def finish(self):
        if self.job is None or not self.job.done():
            return
        self.timer.stop()
        job, self.job = self.job, None
        self.busy(False)
        try:
            report = job.result()
        except Exception as exc:
            self.heading.setText("Simulation failed")
            self.output.setPlainText(
                f"{type(exc).__name__} • No classification available."
            )
            return
        if report["status"] == "cancelled":
            self.heading.setText("Simulation cancelled")
            self.output.setPlainText(
                f"{report['submitted']} notifications submitted. "
                "Partial results discarded."
            )
            return
        match = (
            "As expected" if report["matches_expected"] else "Unexpected classification"
        )
        self.heading.setText(
            f"Simulated {human(report['severity'])}    •    "
            f"{report['score']}/100    •    {human(report['confidence'])} confidence"
        )
        lines = [
            f"{match}    /    Expected {human(report['expected_severity'])}    /    "
            f"Seed {report['seed']}    /    Model {report['model_version']}",
            f"{report['submitted']} notifications → {report['processed']} events    "
            f"Coverage {report['coverage']:.0%}    "
            f"Evidence {report['completeness']:.0%}",
            "",
            f"Detector outcome    {human(report['outcome'])}    /    "
            f"{report['directories']} virtual directories",
            report["summary"],
        ]
        if report["degraded"]:
            lines.append("Simulated collection gap • evidence quality reduced")
        lines.extend(["", "Signal contributions"])
        for signal in report["signals"]:
            reason = signal["excluded"] or (
                f"Observed {signal['observed']}    Threshold {signal['threshold']}"
            )
            lines.append(
                f"{signal['points']}/{signal['weight']}    "
                f"{human(signal['signal'][3:])}    •    {reason}"
            )
        self.output.setPlainText("\n".join(lines))
