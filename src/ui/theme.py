"""Desktop color palettes and risk badges."""

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPainter, QPalette
from PySide6.QtWidgets import QApplication, QStyle, QStyledItemDelegate, QStyleOptionViewItem

from src.security.safety_engine import RiskLevel
from src.security.startup_auditor import StartupRisk

RISK_COLORS = {
    RiskLevel.SAFE: ("#D9F5E8", "#146246"),
    RiskLevel.CAUTION: ("#FBEACA", "#77490D"),
    RiskLevel.CRITICAL: ("#FCE2E4", "#962E39"),
    StartupRisk.SAFE: ("#D9F5E8", "#146246"),
    StartupRisk.IMPORTANT: ("#FBEACA", "#77490D"),
    StartupRisk.CRITICAL: ("#FCE2E4", "#962E39"),
    StartupRisk.SUSPICIOUS: ("#F4E5FF", "#633990"),
}


def apply_theme(app: QApplication, dark: bool) -> None:
    background, panel, text, muted, border, hover = (
        ("#101620", "#171F2C", "#EAF0F9", "#A7B5C8", "#2B3749", "#253348") if dark else
        ("#EDF2F8", "#FFFFFF", "#19273A", "#4D6077", "#CBD6E4", "#E2EBF8")
    )
    palette = QPalette()
    for role, color in (
        (QPalette.ColorRole.Window, background), (QPalette.ColorRole.Base, panel),
        (QPalette.ColorRole.AlternateBase, background), (QPalette.ColorRole.WindowText, text),
        (QPalette.ColorRole.Text, text), (QPalette.ColorRole.Button, panel),
        (QPalette.ColorRole.ButtonText, text), (QPalette.ColorRole.Highlight, hover),
        (QPalette.ColorRole.HighlightedText, text), (QPalette.ColorRole.PlaceholderText, muted),
    ):
        palette.setColor(role, QColor(color))
    for role in (QPalette.ColorRole.Text, QPalette.ColorRole.ButtonText, QPalette.ColorRole.WindowText):
        palette.setColor(QPalette.ColorGroup.Disabled, role, QColor(muted))
    app.setPalette(palette)
    app.setStyleSheet(f"""
        QWidget {{ font-family: 'Segoe UI'; font-size: 13px; }}
        #title {{ font-size: 28px; font-weight: 700; }}
        #section {{ font-size: 16px; font-weight: 600; }}
        #muted, #status {{ color: {muted}; }}
        #panel {{ background: {panel}; border: 1px solid {border}; border-radius: 10px; }}
        #panel QLabel {{ background: transparent; }}
        #metric {{ font-size: 22px; font-weight: 650; }}
        QPushButton, QComboBox, QLineEdit {{
            border: 1px solid {border}; border-radius: 6px; padding: 7px 10px; min-height: 18px;
        }}
        QPushButton:hover:enabled, QComboBox:hover {{ background: {hover}; }}
        QPushButton:focus, QComboBox:focus, QLineEdit:focus, QTreeView:focus, QPlainTextEdit:focus {{
            border: 1px solid #5791F8;
        }}
        QPushButton#primary {{ background: #2459C9; color: #FFFFFF; font-weight: 650; padding: 7px 18px; }}
        QPushButton#primary:hover:enabled {{ background: #326CDD; }}
        QPushButton#primary:disabled {{ background: {hover}; color: {muted}; }}
        QTreeView, QTableWidget, QPlainTextEdit, QListWidget {{ border: 1px solid {border}; border-radius: 6px; }}
        QListWidget::item {{ padding: 8px; }}
        QTreeView::item {{ min-height: 29px; }}
        QHeaderView::section {{ background: {background}; color: {muted}; padding: 8px; border: 0; }}
        QSplitter::handle {{ background: transparent; }}
        QProgressBar {{ border: 0; background: {hover}; border-radius: 3px; max-height: 6px; }}
        QProgressBar::chunk {{ background: #5186F2; border-radius: 3px; }}
    """)


class RiskBadge(QStyledItemDelegate):
    def paint(self, painter, option, index) -> None:
        item = QStyleOptionViewItem(option)
        self.initStyleOption(item, index)
        label = item.text
        if label not in RISK_COLORS:
            super().paint(painter, option, index)
            return
        item.text = ""
        style = option.widget.style() if option.widget else QApplication.style()
        style.drawControl(QStyle.ControlElement.CE_ItemViewItem, item, painter, option.widget)
        background, foreground = RISK_COLORS[label]
        badge = option.rect.adjusted(5, 4, -5, -4)
        badge.setWidth(min(badge.width(), option.fontMetrics.horizontalAdvance(label) + 16))
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(background))
        painter.drawRoundedRect(badge, 5, 5)
        painter.setPen(QColor(foreground))
        painter.drawText(badge, Qt.AlignmentFlag.AlignCenter, label)
        painter.restore()
