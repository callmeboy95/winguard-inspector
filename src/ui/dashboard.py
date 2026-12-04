"""WinGuard Inspector desktop dashboard."""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from threading import Event

import win32api
from PySide6.QtCore import QModelIndex, Qt, QThread, Signal, Slot
from PySide6.QtWidgets import (
    QApplication, QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFrame, QHBoxLayout,
    QHeaderView, QInputDialog, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow,
    QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QSplitter, QTreeView, QVBoxLayout,
    QWidget,
)

from src.core.maintenance import recycle_folder
from src.core.quarantine import QuarantineVault
from src.core.scanner import attribute_labels, format_size, scan
from src.security.safety_engine import RiskLevel, assess
from src.security.startup_inventory import startup_inventory
from src.ui.scan_view import FILTERS, FolderModel, FolderNode, ScanView
from src.ui.theme import RiskBadge, apply_theme


class Job(QThread):
    progress = Signal(int, int)
    phase = Signal(str)
    completed = Signal(object)
    failed = Signal(str)

    def __init__(self, work: Callable[[Job], object], parent: QWidget) -> None:
        super().__init__(parent)
        self.work = work
        self.cancelled = Event()
        self.last_update = 0.0

    def report(self, done: int, total: int) -> None:
        now = time.monotonic()
        if now - self.last_update >= 0.08 or done == total:
            self.last_update = now
            self.progress.emit(done, total)

    def run(self) -> None:
        try:
            self.completed.emit(self.work(self))
        except Exception as error:
            self.failed.emit(str(error) or type(error).__name__)


def _label(text: str, name: str) -> QLabel:
    label = QLabel(text)
    label.setObjectName(name)
    return label


class Dashboard(QMainWindow):
    def __init__(self, initial_path: str = "") -> None:
        super().__init__()
        self.setWindowTitle("WinGuard Inspector")
        self.resize(1370, 820)
        self.setMinimumSize(850, 560)
        self.vault = QuarantineVault()
        self.view: ScanView | None = None
        self.job: Job | None = None
        self.job_kind = ""
        self.close_pending = False

        body = QWidget()
        self.setCentralWidget(body)
        layout = QVBoxLayout(body)
        layout.setContentsMargins(23, 18, 23, 14)
        layout.setSpacing(12)
        heading = QHBoxLayout()
        heading.addWidget(_label("WinGuard Inspector", "title"))
        heading.addStretch()
        self.theme = QPushButton("Tema terang")
        self.theme.setCheckable(True)
        self.theme.toggled.connect(self._toggle_theme)
        heading.addWidget(self.theme)
        self.vault_button = QPushButton("Karantina")
        self.vault_button.clicked.connect(self._open_vault)
        heading.addWidget(self.vault_button)
        self.startup_button = QPushButton("Startup")
        self.startup_button.clicked.connect(self._startup)
        heading.addWidget(self.startup_button)
        layout.addLayout(heading)

        location = QHBoxLayout()
        self.drives = QComboBox()
        self.drives.setAccessibleName("Pilih drive")
        self.drives.addItem("Pilih drive")
        self.drives.addItems([drive for drive in win32api.GetLogicalDriveStrings().split("\0") if drive])
        self.drives.activated.connect(self._choose_drive)
        location.addWidget(self.drives)
        self.path_edit = QLineEdit(initial_path)
        self.path_edit.setAccessibleName("Jalur folder atau drive")
        self.path_edit.setPlaceholderText(r"Pilih drive atau masukkan path, misalnya C:\Users")
        self.path_edit.returnPressed.connect(self._scan)
        location.addWidget(self.path_edit, 1)
        self.browse = QPushButton("Pilih folder…")
        self.browse.clicked.connect(self._browse)
        location.addWidget(self.browse)
        self.scan_mode = QComboBox()
        self.scan_mode.setAccessibleName("Mode pemindaian")
        self.scan_mode.addItems(("Otomatis (drive cepat)", "Inventaris cepat", "Pemeriksaan lengkap"))
        self.scan_mode.setToolTip(
            "Inventaris cepat menghitung ukuran, jumlah file, dan atribut. "
            "Pemeriksaan lengkap juga membaca isi executable dan menilai risiko."
        )
        location.addWidget(self.scan_mode)
        self.scan_button = QPushButton("Pindai")
        self.scan_button.setObjectName("primary")
        self.scan_button.clicked.connect(self._scan)
        location.addWidget(self.scan_button)
        self.cancel = QPushButton("Batalkan")
        self.cancel.clicked.connect(self._cancel_scan)
        self.cancel.hide()
        location.addWidget(self.cancel)
        layout.addLayout(location)

        cards = QHBoxLayout()
        self.metrics = []
        for title in ("Ukuran logis", "Folder terindeks", "Indikator file"):
            frame = QFrame()
            frame.setObjectName("panel")
            column = QVBoxLayout(frame)
            column.setContentsMargins(14, 8, 14, 8)
            column.setSpacing(2)
            column.addWidget(_label(title, "muted"))
            value = _label("—", "metric")
            column.addWidget(value)
            self.metrics.append(value)
            cards.addWidget(frame, 1)
        layout.addLayout(cards)

        split = QSplitter(Qt.Orientation.Horizontal)
        split.setChildrenCollapsible(False)
        left = QWidget()
        results = QVBoxLayout(left)
        results.setContentsMargins(0, 0, 0, 0)
        filter_bar = QHBoxLayout()
        filter_bar.addWidget(_label("Hasil pemindaian", "section"))
        filter_bar.addStretch()
        self.filter = QComboBox()
        self.filter.setAccessibleName("Filter hasil pemindaian")
        self.filter.addItems(FILTERS)
        self.filter.currentIndexChanged.connect(self._filter_view)
        filter_bar.addWidget(self.filter)
        results.addLayout(filter_bar)

        self.tree = QTreeView()
        self.tree.setAccessibleName("Pohon hasil pemindaian")
        self.tree.setUniformRowHeights(True)
        self.tree.setAlternatingRowColors(True)
        self.tree.setAllColumnsShowFocus(True)
        self.tree.setSelectionBehavior(QTreeView.SelectionBehavior.SelectRows)
        self.model = FolderModel(self.tree)
        self.tree.setModel(self.model)
        self.tree.setItemDelegateForColumn(3, RiskBadge(self.tree))
        self.tree.header().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for index, width in enumerate((233, 104, 66, 122, 54, 130, 140)):
            self.tree.setColumnWidth(index, width)
        self.tree.selectionModel().currentChanged.connect(self._inspect)
        results.addWidget(self.tree, 1)
        split.addWidget(left)

        right = QFrame()
        right.setObjectName("panel")
        right.setMinimumWidth(280)
        detail = QVBoxLayout(right)
        detail.setContentsMargins(13, 12, 13, 12)
        detail.addWidget(_label("Inspektur folder", "section"))
        self.description = _label("Pilih folder dari hasil pemindaian.", "muted")
        self.description.setWordWrap(True)
        self.description.setTextFormat(Qt.TextFormat.PlainText)
        self.description.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        detail.addWidget(self.description)
        self.details = QPlainTextEdit()
        self.details.setAccessibleName("Alasan risiko, proses aktif, atribut, dan hash")
        self.details.setReadOnly(True)
        detail.addWidget(self.details, 1)
        self.inspect_folder = QPushButton("Periksa folder ini")
        self.inspect_folder.clicked.connect(self._inspect_selected_folder)
        detail.addWidget(self.inspect_folder)
        self.recycle = QPushButton("Pindahkan ke Recycle Bin")
        self.recycle.clicked.connect(lambda: self._confirm_move(False))
        detail.addWidget(self.recycle)
        self.quarantine = QPushButton("Pindahkan ke karantina")
        self.quarantine.clicked.connect(lambda: self._confirm_move(True))
        detail.addWidget(self.quarantine)
        split.addWidget(right)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 1)
        split.setSizes([970, 325])
        layout.addWidget(split, 1)

        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.setAccessibleName("Progres pemindaian")
        self.progress.hide()
        layout.addWidget(self.progress)
        self.status = _label("Pilih drive atau folder untuk memulai.", "status")
        layout.addWidget(self.status)
        self.path_edit.textChanged.connect(self._refresh_controls)
        self._refresh_controls()

    @Slot(bool)
    def _toggle_theme(self, light: bool) -> None:
        apply_theme(QApplication.instance(), not light)
        self.theme.setText("Tema gelap" if light else "Tema terang")

    @Slot(int)
    def _choose_drive(self, index: int) -> None:
        if index:
            self.path_edit.setText(self.drives.itemText(index))

    @Slot()
    def _browse(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Pilih folder", self.path_edit.text() or str(Path.home()))
        if folder:
            self.path_edit.setText(folder)

    @Slot()
    def _scan(self) -> None:
        path = self.path_edit.text().strip().strip('"')
        if not path or self.job is not None:
            return
        target = Path(os.path.abspath(os.path.expanduser(path)))
        mode = self.scan_mode.currentIndex()
        deep = mode == 2 or (mode == 0 and target.parent != target)
        self._set_view(None)

        def work(job: Job) -> ScanView:
            result = scan(target, heuristics=deep, progress=job.report, cancelled=job.cancelled)
            if job.cancelled.is_set():
                raise InterruptedError("Pemindaian dibatalkan")
            assessments = None
            if deep:
                job.phase.emit(f"Menilai risiko dan proses aktif pada {len(result.folders):,} folder…")
                assessments = assess(result)
            if job.cancelled.is_set():
                raise InterruptedError("Pemindaian dibatalkan")
            return ScanView(result, assessments)

        self._start("scan", "Memeriksa folder…" if deep else "Menginventarisasi folder…", work)

    @Slot()
    def _inspect_selected_folder(self) -> None:
        node = self._selected()
        if node is not None and self.job is None:
            self.path_edit.setText(str(node.stats.path))
            self.scan_mode.setCurrentIndex(2)
            self._scan()

    def _start(self, kind: str, status: str, work: Callable[[Job], object]) -> None:
        if self.job is not None:
            return
        self.job_kind = kind
        self.job = Job(work, self)
        self.job.progress.connect(self._progress)
        self.job.phase.connect(self.status.setText)
        self.job.completed.connect(self._completed)
        self.job.failed.connect(self._error)
        self.job.finished.connect(self._finished)
        self.status.setText(status)
        self.progress.setRange(0, 0)
        self.progress.show()
        self._refresh_controls()
        self.job.start()

    @Slot(int, int)
    def _progress(self, done: int, found: int) -> None:
        if self.job is not None and not self.job.cancelled.is_set():
            self.status.setText(f"{done:,} folder selesai · {found:,} ditemukan sejauh ini"
                                if done < found else f"Menyusun hasil untuk {done:,} folder…")

    def _set_view(self, view: ScanView | None) -> None:
        self.view = view
        show_analysis = view is None or view.assessed
        for index in (1, 3):
            self.filter.model().item(index).setEnabled(show_analysis)
        if not show_analysis and self.filter.currentIndex() in (1, 3):
            self.filter.setCurrentIndex(0)
        if not view:
            values = ("—", "—", "—")
        else:
            stats = view.root.stats
            values = (format_size(stats.size_bytes) + (" · parsial" if stats.incomplete else ""),
                      f"{len(view.result.folders):,}",
                      f"{len(view.result.findings):,}" if view.assessed else "Belum diperiksa")
        for widget, value in zip(self.metrics, values):
            widget.setText(value)
        self._filter_view()

    @Slot()
    def _filter_view(self) -> None:
        self.model.show(self.view, self.filter.currentIndex())
        root = self.model.index(0, 0)
        if root.isValid():
            self.tree.expand(root)
            self.tree.setCurrentIndex(root)
        else:
            self._inspect(QModelIndex())

    @Slot(QModelIndex)
    def _inspect(self, index: QModelIndex) -> None:
        if not index.isValid() or self.view is None:
            self.description.setText("Tidak ada folder pada filter ini." if self.view else "Pilih folder dari hasil pemindaian.")
            self.details.clear()
            self._refresh_controls()
            return
        node = index.internalPointer()
        stats, risk = node.stats, node.risk
        self.description.setText(str(stats.path))
        lines = [f"{stats.subfolder_count:,} subfolder"]
        if risk is None:
            lines.extend(("", "Gunakan Periksa folder ini untuk menilai risiko dan melihat indikator file."))
        else:
            lines.extend((f"{risk.level} · {risk.score}/100", "", "Alasan penilaian"))
            lines.extend(f"• {reason}" for reason in risk.reasons)
            if risk.processes:
                lines.extend(("", "Proses aktif"))
                lines.extend(f"• {process.name} (PID {process.pid})" for process in risk.processes)
        report = self.view
        for title, collection, describe in (
            ("Indikator dan hash SHA-256", report.findings.get(stats.path, ()), self._describe_finding),
            ("File dengan atribut khusus", report.attributes.get(stats.path, ()),
             lambda item: f"{item.path.name} · {', '.join(attribute_labels(item.attributes))}"),
            ("Entri yang dilewati", report.issues.get(stats.path, ()),
             lambda item: f"{item.path.name} · {item.reason}"),
        ):
            if collection:
                lines.extend(("", title))
                lines.extend(describe(item) for item in collection)
        self.details.setPlainText("\n".join(lines))
        self._refresh_controls()

    @staticmethod
    def _describe_finding(finding) -> str:
        lines = [finding.path.name, *(f"  • {clue}" for clue in finding.indicators)]
        if finding.sha256:
            lines.append(f"  SHA-256 {finding.sha256}")
        if finding.error:
            lines.append(f"  Pemeriksaan gagal: {finding.error}")
        return "\n".join(lines)

    def _selected(self) -> FolderNode | None:
        index = self.tree.currentIndex()
        return index.internalPointer() if index.isValid() else None

    @Slot()
    def _refresh_controls(self) -> None:
        busy = self.job is not None
        for widget in (self.drives, self.path_edit, self.browse, self.scan_mode, self.vault_button, self.startup_button):
            widget.setEnabled(not busy)
        self.scan_button.setEnabled(not busy and bool(self.path_edit.text().strip()))
        self.cancel.setVisible(busy and self.job_kind == "scan")
        self.cancel.setEnabled(busy and not self.job.cancelled.is_set())
        node = self._selected()
        unassessed = node is not None and node.risk is None
        self.inspect_folder.setVisible(unassessed)
        self.inspect_folder.setEnabled(not busy)
        allowed = (not busy and node is not None and node.risk is not None
                   and node.risk.level != RiskLevel.CRITICAL and not node.stats.incomplete)
        for button in (self.recycle, self.quarantine):
            button.setEnabled(allowed)

    def _confirm_move(self, quarantine: bool) -> None:
        node = self._selected()
        if self.job or not node or node.risk is None or node.risk.level == RiskLevel.CRITICAL or node.stats.incomplete:
            return
        stats = node.stats
        destination = "karantina" if quarantine else "Recycle Bin"
        summary = (
            f"Pindahkan folder ini ke {destination}?\n\n{stats.path}\n"
            f"Ukuran logis: {format_size(stats.size_bytes)} · {stats.file_count:,} file\n"
            f"Risiko: {node.risk.level} ({node.risk.score}/100)\n\n"
            "Ruang pada volume yang sama biasanya tetap terpakai sampai Recycle Bin dikosongkan."
        )
        if quarantine:
            summary += "\nKarantina juga menyimpan arsip terenkripsi, sehingga pemakaian disk dapat bertambah."
        box = QMessageBox(QMessageBox.Icon.Warning, "Tinjau pemindahan folder", summary,
                          QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, self)
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setDefaultButton(QMessageBox.StandardButton.No)
        if box.exec() != QMessageBox.StandardButton.Yes:
            return
        answer, accepted = QInputDialog.getText(self, "Konfirmasi pemindahan", "Ketik PINDAHKAN untuk melanjutkan:")
        if not accepted or answer.strip() != "PINDAHKAN":
            return
        action = self.vault.move if quarantine else recycle_folder
        self._start("move", f"Memeriksa ulang sebelum memindahkan ke {destination}…", lambda _: action(stats))

    @Slot()
    def _startup(self) -> None:
        self._start("startup", "Membaca entri Startup Windows…", lambda _: startup_inventory())

    def _show_startup(self, report: str) -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle("Startup Windows")
        dialog.resize(780, 490)
        layout = QVBoxLayout(dialog)
        layout.addWidget(_label("Entri Startup dan Registry Run", "section"))
        details = QPlainTextEdit(report)
        details.setAccessibleName("Daftar entri Startup Windows")
        details.setReadOnly(True)
        layout.addWidget(details)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        dialog.exec()

    @Slot()
    def _open_vault(self) -> None:
        try:
            entries = self.vault.entries()
        except (OSError, ValueError, TypeError) as error:
            QMessageBox.warning(self, "Karantina tidak dapat dibuka", str(error))
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Karantina")
        dialog.resize(700, 370)
        layout = QVBoxLayout(dialog)
        layout.addWidget(_label("Arsip karantina", "section"))
        listing = QListWidget()
        listing.setAccessibleName("Daftar arsip karantina")
        for entry in entries:
            local_date = datetime.fromisoformat(entry.created_at).astimezone().strftime("%d/%m/%Y %H:%M")
            status = {"archived": "Arsip tersedia", "quarantined": "Dikarantina", "restored": "Dipulihkan"}.get(entry.status, entry.status)
            item = QListWidgetItem(f"{entry.original}\n{status} · {format_size(entry.size_bytes)} · {local_date}")
            item.setData(Qt.ItemDataRole.UserRole, entry)
            listing.addItem(item)
        layout.addWidget(listing)
        if not entries:
            layout.addWidget(_label("Karantina masih kosong.", "muted"))
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        restore = buttons.addButton("Pulihkan ke lokasi asli", QDialogButtonBox.ButtonRole.AcceptRole)
        restore.setEnabled(False)
        buttons.rejected.connect(dialog.reject)
        buttons.accepted.connect(dialog.accept)
        listing.currentItemChanged.connect(
            lambda current, _previous: restore.setEnabled(
                current is not None and current.data(Qt.ItemDataRole.UserRole).status != "restored"
            )
        )
        layout.addWidget(buttons)
        if dialog.exec() == QDialog.DialogCode.Accepted and listing.currentItem():
            entry = listing.currentItem().data(Qt.ItemDataRole.UserRole)
            if QMessageBox.question(self, "Pulihkan folder", f"Pulihkan ke lokasi asli?\n{entry.original}",
                                    defaultButton=QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes:
                self._start("restore", "Memverifikasi arsip dan memulihkan folder…",
                            lambda _: self.vault.restore(entry.id))

    @Slot(object)
    def _completed(self, result) -> None:
        if self.job_kind == "scan":
            if not self.job.cancelled.is_set():
                self._set_view(result)
                label = "Pemeriksaan lengkap selesai" if result.assessed else "Inventaris cepat selesai"
                self.status.setText(f"{label} · {len(result.result.issues):,} entri dilewati")
        elif self.job_kind == "startup":
            self.status.setText("Inventaris Startup selesai.")
            self._show_startup(result)
        else:
            self._set_view(None)
            self.status.setText("Folder dipindahkan. Pindai ulang untuk memperbarui hasil."
                                if self.job_kind == "move" else f"Folder dipulihkan ke {result}")

    @Slot(str)
    def _error(self, message: str) -> None:
        self.status.setText(message)
        if not self.job.cancelled.is_set():
            if self.job_kind in ("move", "restore"):
                self._set_view(None)
            QMessageBox.warning(self, "Operasi tidak selesai", message)

    @Slot()
    def _finished(self) -> None:
        self.job.deleteLater()
        self.job = None
        self.progress.hide()
        self._refresh_controls()
        if self.close_pending:
            self.close()

    @Slot()
    def _cancel_scan(self) -> None:
        if self.job and self.job_kind == "scan":
            self.job.cancelled.set()
            self.status.setText("Membatalkan pemindaian…")
            self._refresh_controls()

    def closeEvent(self, event) -> None:
        if self.job:
            event.ignore()
            if self.job_kind == "scan":
                self.close_pending = True
                self._cancel_scan()
            else:
                self.status.setText("Tunggu hingga operasi folder selesai.")
        else:
            super().closeEvent(event)
