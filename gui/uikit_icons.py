"""A small geometric icon set, stroked in a single colour.

No emoji and no bitmaps. Each icon is drawn with QPainter on a 24x24 grid and
scaled, so it stays crisp at nav-rail and button sizes and takes its colour from
a theme token. Geometry, not pictures. From the desktop UI kit, with a few marks
added for TOP RECON (network, radar, key, pause, stop, target).
"""

from __future__ import annotations

import math
from typing import Callable, Dict

from PyQt6.QtCore import Qt, QRectF, QPointF
from PyQt6.QtGui import QColor, QIcon, QPainter, QPen, QPixmap, QPolygonF


def _poly(pts):
    return QPolygonF([QPointF(x, y) for x, y in pts])


def _home(p: QPainter) -> None:
    p.drawPolyline(_poly([(4, 11.5), (12, 4.5), (20, 11.5)]))
    p.drawPolyline(_poly([(6, 10.5), (6, 20), (18, 20), (18, 10.5)]))


def _shield(p: QPainter) -> None:
    p.drawPolyline(_poly([(12, 3.5), (19, 6.5), (19, 12), (12, 20.5),
                          (5, 12), (5, 6.5), (12, 3.5)]))
    p.drawPolyline(_poly([(8.5, 12), (11, 14.5), (15.5, 9.5)]))


def _analytics(p: QPainter) -> None:
    p.drawLine(QPointF(5, 20), QPointF(20, 20))
    p.drawLine(QPointF(8, 20), QPointF(8, 13))
    p.drawLine(QPointF(12, 20), QPointF(12, 7.5))
    p.drawLine(QPointF(16, 20), QPointF(16, 15))


def _reports(p: QPainter) -> None:
    p.drawPolyline(_poly([(6, 4), (14, 4), (18, 8), (18, 20), (6, 20), (6, 4)]))
    p.drawPolyline(_poly([(14, 4), (14, 8), (18, 8)]))
    p.drawLine(QPointF(9, 12), QPointF(15, 12))
    p.drawLine(QPointF(9, 15), QPointF(15, 15))
    p.drawLine(QPointF(9, 18), QPointF(13, 18))


def _settings(p: QPainter) -> None:
    p.drawEllipse(QRectF(9, 9, 6, 6))
    cx, cy = 12, 12
    for k in range(8):
        a = k * math.pi / 4
        p.drawLine(QPointF(cx + 6.5 * math.cos(a), cy + 6.5 * math.sin(a)),
                   QPointF(cx + 9 * math.cos(a), cy + 9 * math.sin(a)))


def _menu(p: QPainter) -> None:
    for y in (8, 12, 16):
        p.drawLine(QPointF(5, y), QPointF(19, y))


def _chevron_left(p: QPainter) -> None:
    p.drawPolyline(_poly([(14.5, 6.5), (9, 12), (14.5, 17.5)]))


def _chevron_right(p: QPainter) -> None:
    p.drawPolyline(_poly([(9.5, 6.5), (15, 12), (9.5, 17.5)]))


def _clock(p: QPainter) -> None:
    p.drawEllipse(QRectF(4, 4, 16, 16))
    p.drawLine(QPointF(12, 12), QPointF(12, 7.5))
    p.drawLine(QPointF(12, 12), QPointF(15, 13.5))


def _upload(p: QPainter) -> None:
    p.drawPolyline(_poly([(5, 14), (5, 20), (19, 20), (19, 14)]))
    p.drawLine(QPointF(12, 16), QPointF(12, 4.5))
    p.drawPolyline(_poly([(8, 8), (12, 4.5), (16, 8)]))


def _download(p: QPainter) -> None:
    p.drawPolyline(_poly([(5, 14), (5, 20), (19, 20), (19, 14)]))
    p.drawLine(QPointF(12, 4.5), QPointF(12, 15.5))
    p.drawPolyline(_poly([(8, 12), (12, 15.5), (16, 12)]))


def _add(p: QPainter) -> None:
    p.drawLine(QPointF(12, 6), QPointF(12, 18))
    p.drawLine(QPointF(6, 12), QPointF(18, 12))


def _trash(p: QPainter) -> None:
    p.drawLine(QPointF(5, 7), QPointF(19, 7))
    p.drawPolyline(_poly([(9, 7), (9, 5), (15, 5), (15, 7)]))
    p.drawPolyline(_poly([(7, 7), (8, 20), (16, 20), (17, 7)]))


def _play(p: QPainter) -> None:
    pen = p.pen()
    p.setBrush(QColor(pen.color()))
    p.drawPolygon(_poly([(9, 6), (19, 12), (9, 18)]))
    p.setBrush(Qt.BrushStyle.NoBrush)


def _pause(p: QPainter) -> None:
    p.drawLine(QPointF(9.5, 6), QPointF(9.5, 18))
    p.drawLine(QPointF(14.5, 6), QPointF(14.5, 18))


def _stop(p: QPainter) -> None:
    p.drawRect(QRectF(7, 7, 10, 10))


def _workspace(p: QPainter) -> None:
    p.drawPolyline(_poly([(12, 4), (20, 8), (12, 12), (4, 8), (12, 4)]))
    p.drawPolyline(_poly([(4, 12), (12, 16), (20, 12)]))


def _network(p: QPainter) -> None:
    # three nodes linked to a centre: the pivot graph
    pts = [(12, 5), (5.5, 17), (18.5, 17)]
    p.drawLine(QPointF(12, 8), QPointF(12, 12))
    p.drawLine(QPointF(10, 13), QPointF(7, 15.5))
    p.drawLine(QPointF(14, 13), QPointF(17, 15.5))
    for x, y in pts:
        p.drawEllipse(QRectF(x - 2, y - 2, 4, 4))
    p.drawEllipse(QRectF(10, 10, 4, 4))


def _radar(p: QPainter) -> None:
    p.drawArc(QRectF(4, 4, 16, 16), 0, 360 * 16)
    p.drawArc(QRectF(7.5, 7.5, 9, 9), 0, 360 * 16)
    p.drawLine(QPointF(12, 12), QPointF(18.5, 7.5))


def _target(p: QPainter) -> None:
    p.drawEllipse(QRectF(5, 5, 14, 14))
    p.drawEllipse(QRectF(9.5, 9.5, 5, 5))
    p.drawLine(QPointF(12, 2.5), QPointF(12, 6))
    p.drawLine(QPointF(12, 18), QPointF(12, 21.5))
    p.drawLine(QPointF(2.5, 12), QPointF(6, 12))
    p.drawLine(QPointF(18, 12), QPointF(21.5, 12))


def _search(p: QPainter) -> None:
    p.drawEllipse(QRectF(5, 5, 10, 10))
    p.drawLine(QPointF(14.5, 14.5), QPointF(19.5, 19.5))


def _export(p: QPainter) -> None:
    p.drawPolyline(_poly([(5, 14), (5, 20), (19, 20), (19, 14)]))
    p.drawLine(QPointF(12, 15), QPointF(12, 4.5))
    p.drawPolyline(_poly([(8.5, 8), (12, 4.5), (15.5, 8)]))


def _filter(p: QPainter) -> None:
    p.drawPolyline(_poly([(5, 6), (19, 6), (13.5, 12.5), (13.5, 18),
                          (10.5, 16), (10.5, 12.5), (5, 6)]))


def _link(p: QPainter) -> None:
    p.drawPolyline(_poly([(10, 9), (7, 9), (5, 11), (5, 13), (7, 15), (10, 15)]))
    p.drawPolyline(_poly([(14, 9), (17, 9), (19, 11), (19, 13), (17, 15), (14, 15)]))
    p.drawLine(QPointF(9, 12), QPointF(15, 12))


def _check(p: QPainter) -> None:
    p.drawPolyline(_poly([(5, 12.5), (10, 17), (19, 7)]))


def _alert(p: QPainter) -> None:
    p.drawPolyline(_poly([(12, 4), (20, 19), (4, 19), (12, 4)]))
    p.drawLine(QPointF(12, 10), QPointF(12, 14.5))
    p.drawPoint(QPointF(12, 17))


def _gauge(p: QPainter) -> None:
    p.drawArc(QRectF(4, 6, 16, 16), 20 * 16, 140 * 16)
    p.drawLine(QPointF(12, 18), QPointF(15.5, 9.5))


def _key(p: QPainter) -> None:
    p.drawEllipse(QRectF(5, 7, 7, 7))
    p.drawLine(QPointF(11, 11.5), QPointF(19, 11.5))
    p.drawLine(QPointF(16, 11.5), QPointF(16, 14.5))
    p.drawLine(QPointF(18.5, 11.5), QPointF(18.5, 13.5))


def _win_min(p: QPainter) -> None:
    p.drawLine(QPointF(6, 13), QPointF(18, 13))


def _win_max(p: QPainter) -> None:
    p.drawRect(QRectF(6, 6, 12, 12))


def _win_restore(p: QPainter) -> None:
    p.drawPolyline(_poly([(9, 8), (9, 6), (18, 6), (18, 15), (16, 15)]))
    p.drawRect(QRectF(6, 9, 10, 9))


def _win_close(p: QPainter) -> None:
    p.drawLine(QPointF(7, 7), QPointF(17, 17))
    p.drawLine(QPointF(17, 7), QPointF(7, 17))


_ICONS: Dict[str, Callable[[QPainter], None]] = {
    "home": _home, "verification": _shield, "shield": _shield,
    "analytics": _analytics, "reports": _reports, "settings": _settings,
    "menu": _menu, "chevron_left": _chevron_left, "chevron_right": _chevron_right,
    "clock": _clock, "upload": _upload, "download": _download, "add": _add,
    "trash": _trash, "play": _play, "pause": _pause, "stop": _stop,
    "workspace": _workspace, "network": _network, "radar": _radar,
    "target": _target, "search": _search, "export": _export, "filter": _filter,
    "link": _link, "check": _check, "alert": _alert, "gauge": _gauge,
    "key": _key, "win_min": _win_min, "win_max": _win_max,
    "win_restore": _win_restore, "win_close": _win_close,
}


def pixmap(name: str, size: int = 20, color: str = "#d6e4ee",
           width: float = 1.8) -> QPixmap:
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    draw = _ICONS.get(name)
    if draw is None:
        return pm
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    scale = size / 24.0
    p.scale(scale, scale)
    pen = QPen(QColor(color))
    pen.setWidthF(width / scale)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    draw(p)
    p.end()
    return pm


def icon(name: str, size: int = 20, color: str = "#d6e4ee") -> QIcon:
    return QIcon(pixmap(name, size, color))
