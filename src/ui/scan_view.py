"""Tree data and Qt model for the scan dashboard."""

from __future__ import annotations

import stat
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QAbstractItemModel, QModelIndex, Qt

from src.core.scanner import FolderStats, ScanResult, format_size
from src.security.safety_engine import Assessment, RiskLevel

FILTERS = (
    "Semua folder", "Sampah aman dihapus", "Tersembunyi",
    "Mencurigakan", "Ukuran besar (> 500 MB)",
)
COLUMNS = ("Folder", "Ukuran", "File", "Status risiko", "Skor", "Atribut", "Akses terakhir")


@dataclass(slots=True, eq=False)
class FolderNode:
    stats: FolderStats
    risk: Assessment | None
    parent: FolderNode | None = None
    children: list[list[FolderNode]] = field(default_factory=lambda: [[] for _ in FILTERS])
    rows: list[int] = field(default_factory=lambda: [0] * len(FILTERS))


class ScanView:
    def __init__(self, result: ScanResult, assessments: dict[Path, Assessment] | None) -> None:
        self.result = result
        self.assessed = assessments is not None
        self.findings = defaultdict(list)
        self.attributes = defaultdict(list)
        self.issues = defaultdict(list)
        for item in result.findings:
            self.findings[item.path.parent].append(item)
        for item in result.attributed_files:
            self.attributes[item.path.parent].append(item)
        for item in result.issues:
            path = item.path if item.path in result.folders else item.path.parent
            self.issues[path].append(item)

        children = defaultdict(list)
        matching = {}
        for path, stats in result.folders.items():
            node = FolderNode(stats, assessments[path] if assessments is not None else None)
            attributed = any(
                item.attributes & stat.FILE_ATTRIBUTE_HIDDEN for item in self.attributes.get(path, ())
            )
            included = [
                True, node.risk is not None and node.risk.level == RiskLevel.SAFE,
                bool(stats.attributes & stat.FILE_ATTRIBUTE_HIDDEN) or attributed,
                bool(self.findings.get(path)), stats.size_bytes > 500 * 1024**2,
            ]
            for child in sorted(children.pop(path, ()), key=lambda item: item.stats.path.name.casefold()):
                child.parent = node
                for index, show in enumerate(matching.pop(child)):
                    if show:
                        child.rows[index] = len(node.children[index])
                        node.children[index].append(child)
                        included[index] = True
            matching[node] = included
            if path == result.root:
                self.root = node
                self.root_visible = included
            else:
                children[path.parent].append(node)


class FolderModel(QAbstractItemModel):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.view: ScanView | None = None
        self.mode = 0

    def show(self, view: ScanView | None, mode: int) -> None:
        self.beginResetModel()
        self.view, self.mode = view, mode
        self.endResetModel()

    def columnCount(self, parent=QModelIndex()) -> int:
        return len(COLUMNS)

    def rowCount(self, parent=QModelIndex()) -> int:
        if parent.isValid():
            return len(parent.internalPointer().children[self.mode]) if parent.column() == 0 else 0
        return int(self.view is not None and self.view.root_visible[self.mode])

    def index(self, row: int, column: int, parent=QModelIndex()) -> QModelIndex:
        if not self.hasIndex(row, column, parent):
            return QModelIndex()
        node = parent.internalPointer().children[self.mode][row] if parent.isValid() else self.view.root
        return self.createIndex(row, column, node)

    def parent(self, index: QModelIndex) -> QModelIndex:
        if not index.isValid() or (node := index.internalPointer().parent) is None:
            return QModelIndex()
        return self.createIndex(node.rows[self.mode], 0, node)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return COLUMNS[section]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        node = index.internalPointer()
        stats, risk = node.stats, node.risk
        if role == Qt.ItemDataRole.ToolTipRole:
            return str(stats.path)
        if role != Qt.ItemDataRole.DisplayRole:
            return None
        match index.column():
            case 0:
                return stats.path.name or str(stats.path)
            case 1:
                return format_size(stats.size_bytes) + (" · parsial" if stats.incomplete else "")
            case 2:
                return f"{stats.file_count:,}"
            case 3:
                return risk.level.value if risk else "Belum dinilai"
            case 4:
                return risk.score if risk else "—"
            case 5:
                return ", ".join(stats.attribute_labels) or "—"
            case 6:
                return datetime.fromtimestamp(stats.atime).strftime("%d/%m/%Y %H:%M") if stats.atime is not None else "—"
        return None
