"""Auditor and backup pages for the desktop dashboard."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QObject, Qt, QUrl, Slot
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QComboBox, QFrame, QHBoxLayout, QHeaderView, QLabel, QMessageBox, QPlainTextEdit,
    QProgressBar, QPushButton, QSplitter, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from src.core.scanner import ScanResult
from src.core.startup_manager import StartupBackup, StartupManager, is_administrator, restart_as_admin
from src.core.startup_scanner import StartupSource, scan_startup
from src.security.signature_verifier import local_file_info
from src.security.startup_auditor import StartupAssessment, StartupRisk, audit_startup
from src.ui.job import Job
from src.ui.theme import RiskBadge


def _label(text: str, name: str) -> QLabel:
    label = QLabel(text)
    label.setObjectName(name)
    return label


def _table(headers: tuple[str, ...]) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
    table.setAlternatingRowColors(True)
    table.verticalHeader().hide()
    table.verticalHeader().setDefaultSectionSize(30)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    table.horizontalHeader().setStretchLastSection(True)
    return table


def _fill(table: QTableWidget, rows: list[tuple[str, ...]]) -> None:
    table.blockSignals(True)
    table.setUpdatesEnabled(False)
    try:
        table.clearContents()
        table.setRowCount(len(rows))
        for row, values in enumerate(rows):
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setToolTip(value)
                table.setItem(row, column, item)
        if rows:
            table.selectRow(0)
    finally:
        table.blockSignals(False)
        table.setUpdatesEnabled(True)


class StartupCenter(QObject):
    def __init__(self, window: QWidget, disk_snapshot: Callable[[], ScanResult | None]) -> None:
        super().__init__(window)
        self.window = window
        self.disk_snapshot = disk_snapshot
        self.manager = StartupManager()
        self.admin = is_administrator()
        self.job: Job | None = None
        self.on_result: Callable | None = None
        self.assessments: tuple[StartupAssessment, ...] = ()
        self.filtered: list[StartupAssessment] = []
        self.records: tuple[StartupBackup, ...] = ()
        self.issues: tuple[str, ...] = ()
        self.audit_page = QWidget()
        self.backup_page = QWidget()
        self._setup_audit()
        self._setup_backup()
        self._render_audit()

    def _heading(self, text: str, layout: QVBoxLayout, page: int) -> None:
        header = QHBoxLayout()
        header.addWidget(_label(text, "title"))
        header.addStretch()
        if not self.admin:
            admin = QPushButton("Restart as Administrator")
            admin.clicked.connect(lambda: self._elevate(page))
            header.addWidget(admin)
        layout.addLayout(header)

    def _setup_audit(self) -> None:
        layout = QVBoxLayout(self.audit_page)
        self._heading("Startup & Service Auditor", layout, 1)
        cards = QHBoxLayout()
        self.metrics = []
        for caption in ("Total auto-start", "Aman dinonaktifkan", "Mencurigakan", "Mode akses"):
            card = QFrame()
            card.setObjectName("panel")
            contents = QVBoxLayout(card)
            contents.addWidget(_label(caption, "muted"))
            value = _label("—", "metric")
            contents.addWidget(value)
            self.metrics.append(value)
            cards.addWidget(card)
        layout.addLayout(cards)
        controls = QHBoxLayout()
        self.scan_button = QPushButton("Pindai startup")
        self.scan_button.setObjectName("primary")
        self.scan_button.clicked.connect(self.scan)
        controls.addWidget(self.scan_button)
        self.filter = QComboBox()
        self.filter.setAccessibleName("Filter item startup")
        self.filter.addItems(("Semua item", "Aman dinonaktifkan", "Mencurigakan",
                              "Registry & Folder", "Task Scheduler", "Services"))
        self.filter.currentIndexChanged.connect(self._render_audit)
        controls.addWidget(self.filter)
        self.issue_button = QPushButton("Rincian akses")
        self.issue_button.clicked.connect(self._show_issues)
        controls.addWidget(self.issue_button)
        controls.addStretch()
        layout.addLayout(controls)

        split = QSplitter(Qt.Orientation.Horizontal)
        split.setChildrenCollapsible(False)
        self.table = _table(("Nama program", "Sumber", "Status keamanan", "Publisher & Signature", "Penjelasan singkat"))
        self.table.setAccessibleName("Item auto-start")
        for column, width in enumerate((165, 125, 168, 185)):
            self.table.setColumnWidth(column, width)
        self.table.setItemDelegateForColumn(2, RiskBadge(self.table))
        self.table.itemSelectionChanged.connect(self._inspect)
        split.addWidget(self.table)
        panel = QFrame()
        panel.setObjectName("panel")
        panel.setMinimumWidth(280)
        detail_layout = QVBoxLayout(panel)
        detail_layout.addWidget(_label("Inspektur item", "section"))
        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setAccessibleName("Detail perintah dan indikator startup")
        detail_layout.addWidget(self.detail)
        self.location_button = QPushButton("Buka lokasi file")
        self.location_button.clicked.connect(self._open_location)
        detail_layout.addWidget(self.location_button)
        self.disable_button = QPushButton("Nonaktifkan")
        self.disable_button.clicked.connect(self._disable)
        detail_layout.addWidget(self.disable_button)
        split.addWidget(panel)
        split.setSizes([850, 360])
        layout.addWidget(split, 1)
        self.audit_progress = QProgressBar()
        self.audit_progress.setRange(0, 0)
        self.audit_progress.hide()
        layout.addWidget(self.audit_progress)
        self.audit_status = _label("Jalankan audit untuk melihat item startup Windows.", "status")
        self.audit_status.setWordWrap(True)
        layout.addWidget(self.audit_status)

    def _setup_backup(self) -> None:
        layout = QVBoxLayout(self.backup_page)
        self._heading("Backup & Restore Center", layout, 2)
        self.backup_table = _table(("Nama program", "Sumber", "Status cadangan", "Waktu", "Lokasi asli"))
        self.backup_table.setAccessibleName("Cadangan konfigurasi startup")
        self.backup_table.itemSelectionChanged.connect(self._controls)
        layout.addWidget(self.backup_table, 1)
        actions = QHBoxLayout()
        self.refresh_button = QPushButton("Muat ulang")
        self.refresh_button.clicked.connect(self.refresh_backups)
        actions.addWidget(self.refresh_button)
        self.restore_button = QPushButton("Aktifkan kembali")
        self.restore_button.clicked.connect(self._restore)
        actions.addWidget(self.restore_button)
        actions.addStretch()
        layout.addLayout(actions)
        self.backup_status = _label("Cadangan startup disimpan lokal untuk akun Windows ini.", "status")
        self.backup_status.setWordWrap(True)
        layout.addWidget(self.backup_status)

    def _start(self, work: Callable[[Job], object], received: Callable, status: QLabel, message: str) -> None:
        if self.job is not None:
            return
        status.setText(message)
        self.on_result = received
        self.active_status = status
        self.job = Job(work, self.window)
        self.job.phase.connect(status.setText)
        self.job.completed.connect(self._received)
        self.job.failed.connect(self._failed)
        self.job.finished.connect(self._finished)
        self.audit_progress.setVisible(status is self.audit_status)
        self._controls()
        self.job.start()

    @Slot(object)
    def _received(self, result) -> None:
        self.on_result(result)

    @Slot(str)
    def _failed(self, error: str) -> None:
        self.active_status.setText(error)

    @Slot()
    def _finished(self) -> None:
        self.job.deleteLater()
        self.job = None
        self.on_result = None
        self.audit_progress.hide()
        self._controls()

    @Slot()
    def scan(self) -> None:
        disk = self.disk_snapshot()

        def work(job: Job):
            scan = scan_startup(job.cancelled, job.phase.emit)
            return audit_startup(scan, disk, job.cancelled, job.phase.emit), scan.issues

        self._start(work, self._audit_complete, self.audit_status, "Memindai item startup…")

    def _audit_complete(self, result) -> None:
        self.assessments, self.issues = result
        self.audit_status.setText(f"{len(self.assessments):,} item diaudit · {len(self.issues):,} keterbatasan akses")
        self._render_audit()

    @Slot()
    def _render_audit(self) -> None:
        filter_index = self.filter.currentIndex()
        self.filtered = [
            item for item in self.assessments if (
                filter_index == 0 or
                (filter_index == 1 and item.risk == StartupRisk.SAFE) or
                (filter_index == 2 and item.risk == StartupRisk.SUSPICIOUS) or
                (filter_index == 3 and item.entry.source in (StartupSource.REGISTRY, StartupSource.FOLDER)) or
                (filter_index == 4 and item.entry.source == StartupSource.TASK) or
                (filter_index == 5 and item.entry.source == StartupSource.SERVICE)
            )
        ]
        metrics = (f"{len(self.assessments):,}", f"{sum(item.risk == StartupRisk.SAFE for item in self.assessments):,}",
                   f"{sum(item.risk == StartupRisk.SUSPICIOUS for item in self.assessments):,}",
                   "Administrator" if self.admin else "User Mode")
        for value, metric in zip(self.metrics, metrics):
            value.setText(metric)
        values = []
        for assessment in self.filtered:
            entry = assessment.entry
            signature = "; ".join(dict.fromkeys(
                f"{item.signature.publisher} · {item.signature.status}" for item in assessment.evidence
            )) or "Belum terverifikasi"
            values.append((entry.name or "(default)", entry.source.value, assessment.risk.value,
                           signature, assessment.explanation))
        _fill(self.table, values)
        self._inspect()

    def _selected(self) -> StartupAssessment | None:
        row = self.table.currentRow()
        return self.filtered[row] if 0 <= row < len(self.filtered) else None

    @Slot()
    def _inspect(self) -> None:
        item = self._selected()
        if not item:
            self.detail.clear()
            self._controls()
            return
        entry = item.entry
        details = [f"{entry.name or '(default)'} · {item.risk}", item.explanation,
                   f"Sumber: {entry.source} · {entry.location}"]
        if entry.account:
            details.append(f"Akun: {entry.account}")
        if entry.trigger:
            details.append(f"Pemicu: {entry.trigger}")
        if entry.source == StartupSource.SERVICE:
            details.append("Startup: Automatic (Delayed Start)" if entry.delayed else "Startup: Automatic")
        for (raw, args), launch in zip(entry.launches, item.evidence):
            details.extend(("", f"Perintah asli: {raw} {args or ''}".rstrip(),
                            f"Target: {launch.command.path or 'Belum dapat diidentifikasi'}",
                            f"Argumen: {launch.command.arguments or '—'}",
                            f"Signature: {launch.signature.status} · {launch.signature.publisher}",
                            f"SHA-256: {launch.signature.sha256 or '—'}"))
            if launch.signature.error:
                details.append(launch.signature.error)
        details.extend(("", "Alasan penilaian", *item.reasons))
        self.detail.setPlainText("\n".join(details))
        self._controls()

    @Slot()
    def _controls(self) -> None:
        idle = self.job is None
        self.scan_button.setEnabled(idle)
        self.refresh_button.setEnabled(idle)
        self.issue_button.setEnabled(bool(self.issues))
        item = self._selected()
        self.disable_button.setEnabled(idle and item is not None and item.can_disable)
        self.location_button.setEnabled(item is not None and any(launch.command.path and launch.signature.sha256
                                                                 for launch in item.evidence))
        self.restore_button.setEnabled(idle and 0 <= self.backup_table.currentRow() < len(self.records))

    def _elevate(self, page: int) -> None:
        if self.job:
            return
        try:
            restart_as_admin(page)
        except OSError as error:
            QMessageBox.warning(self.window, "Elevasi Windows", str(error))
            return
        self.window.close()

    @Slot()
    def _show_issues(self) -> None:
        dialog = QMessageBox(self.window)
        dialog.setWindowTitle("Keterbatasan akses pemindaian")
        dialog.setTextFormat(Qt.TextFormat.PlainText)
        dialog.setText(f"Windows melaporkan {len(self.issues):,} keterbatasan saat membaca sumber startup.")
        dialog.setDetailedText("\n".join(self.issues))
        dialog.exec()

    @Slot()
    def _open_location(self) -> None:
        item = self._selected()
        if not item:
            return
        path = next((launch.command.path for launch in item.evidence
                     if launch.command.path and launch.signature.sha256), None)
        if path is not None:
            try:
                local_file_info(path)
                if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(path.parent))):
                    raise OSError("Windows gagal membuka folder lokasi file")
            except (ValueError, OSError) as error:
                self.audit_status.setText(str(error))

    @Slot()
    def _disable(self) -> None:
        item = self._selected()
        if self.job or not item or not item.can_disable:
            return
        if item.entry.machine and not self.admin:
            self._elevate(1)
            return
        operation = ("Ubah mode layanan ini ke Manual?" if item.entry.source == StartupSource.SERVICE
                     else "Nonaktifkan item startup ini?")
        if not self._confirm("Ubah startup Windows", f"{operation}\n\n{item.entry.name}\n{item.explanation}"):
            return

        def updated(_):
            self.assessments = tuple(value for value in self.assessments if value.entry.key != item.entry.key)
            self.audit_status.setText("Perubahan tersimpan. Buka Backup & Restore Center untuk mengembalikannya.")
            self._render_audit()

        self._start(lambda _: self.manager.disable(item), updated, self.audit_status, "Mencadangkan item startup…")

    @Slot()
    def refresh_backups(self) -> None:
        self._start(lambda _: self.manager.backups(), self._show_backups, self.backup_status, "Membaca cadangan…")

    def _show_backups(self, records: tuple[StartupBackup, ...]) -> None:
        self.records = records
        values = [
            (item.entry.name or "(default)", item.entry.source.value,
             "Dinonaktifkan" if item.state == "disabled" else "Periksa kembali",
             datetime.fromisoformat(item.created_at).astimezone().strftime("%d/%m/%Y %H:%M"),
             item.entry.location)
            for item in records
        ]
        _fill(self.backup_table, values)
        self.backup_status.setText(f"{len(records):,} cadangan tersedia"
                                   + ("" if self.admin else " · Cadangan sistem tersedia dalam mode Administrator"))
        self._controls()

    def _confirm(self, title: str, message: str) -> bool:
        box = QMessageBox(QMessageBox.Icon.Warning, title, message,
                          QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, self.window)
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setDefaultButton(QMessageBox.StandardButton.No)
        return box.exec() == QMessageBox.StandardButton.Yes

    @Slot()
    def _restore(self) -> None:
        row = self.backup_table.currentRow()
        if self.job or not 0 <= row < len(self.records):
            return
        record = self.records[row]
        if not self._confirm("Pulihkan konfigurasi startup",
                             f"Aktifkan kembali item ini saat Windows memulai?\n\n{record.entry.name}"):
            return

        def restored(_):
            self._show_backups(tuple(item for item in self.records if item.id != record.id))
            self.backup_status.setText("Konfigurasi startup berhasil dipulihkan.")

        self._start(lambda _: self.manager.restore(record.id, record.entry.machine), restored,
                    self.backup_status, "Memulihkan dari cadangan…")
