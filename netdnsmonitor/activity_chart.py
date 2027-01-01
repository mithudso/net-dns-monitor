"""Local-time history navigation and native rendering for recorded observations.

The chart shows recorded samples, independent of the incident text search.
Calendar cells show the most severe observation, never an uptime estimate.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta

from netdnsmonitor.graphs import _draw_text, scale

METRICS = (("rtt_ms", "Latency", "ms"), ("loss_pct", "Loss", "%"), ("dns_ms", "DNS", "ms"))
ZOOMS = (("10 min", 600), ("Hour", 3600), ("Day", None))
# A missing check is distinct from a sleeping Mac and from a measured failure.
STATES = {
    "healthy": ("Passed", "systemGreenColor", "·"),
    "sleep": ("Asleep", "systemGrayColor", "z"),
    "unknown": ("Unknown", "systemGrayColor", "?"),
    "ping": ("Ping unavailable", "systemOrangeColor", "~"),
    "degraded": ("Degraded", "systemOrangeColor", "~"),
    "dns": ("DNS failure", "systemRedColor", "!"),
    "network": ("Connection failure", "systemRedColor", "!"),
}
_RANK = {state: rank for rank, state in enumerate(STATES)}


def _number(value: object, maximum: float) -> float | None:
    if type(value) in (int, float) and 0 <= value <= maximum:
        return float(value)
    return None


@dataclass(frozen=True, slots=True)
class Reading:
    at: float
    status: str
    event: str
    values: tuple[float | None, ...]
    cadence: float
    network: str | None = field(repr=False)

    def connects_to(self, previous: Reading | None) -> bool:
        """Older samples can be sparse. Never interpolate over missed checks or a new path."""
        return bool(
            previous
            and previous.network == self.network
            and self.status not in ("sleep", "unknown")
            and previous.status not in ("sleep", "unknown")
            and 0 < self.at - previous.at <= 1.6 * previous.cadence
        )

    @property
    def day(self) -> date:
        return datetime.fromtimestamp(self.at).date()

    def describe(self) -> str:
        stamp = datetime.fromtimestamp(self.at).astimezone().strftime("%b %d · %H:%M:%S %Z")
        fields = [stamp, STATES[self.status][0]]
        for (_, label, unit), value in zip(METRICS, self.values, strict=True):
            fields.append(f"{label} {value:g} {unit}" if value is not None else f"{label} —")
        if self.event:
            fields.append(self.event)
        return "   ·   ".join(fields)


def _readings(records: list[dict]):
    for row in records:
        if not isinstance(row, dict):
            continue
        at = _number(row.get("at"), 32_503_680_000)  # year 3000, safe for local conversion
        if at is None:
            continue
        status = str(row.get("status"))
        if status not in STATES:
            status = "unknown"
        yield Reading(
            at,
            status,
            str(row.get("event") or "")[:256],
            tuple(
                _number(row.get(key), 100 if key == "loss_pct" else 86_400_000)
                for key, _, _ in METRICS
            ),
            _number(row.get("cadence", 30), 86400) or 0,
            row.get("network") if isinstance(row.get("network"), str) else None,
        )


class Activity:
    """Map calendar, time zoom and event navigation to the same observation."""

    def __init__(self, records: list[dict]):
        self.rows = sorted(_readings(records), key=lambda row: row.at)
        self.times = [row.at for row in self.rows]
        self.events: list[int] = []
        self.days: dict[date, int] = {}
        for i, row in enumerate(self.rows):
            if row.event or (i and row.status != self.rows[i - 1].status):
                self.events.append(i)
            prior = self.days.get(row.day)
            if prior is None or _RANK[row.status] >= _RANK[self.rows[prior].status]:
                self.days[row.day] = i
        self.selected = len(self.rows) - 1

    def adjacent(self, direction: int) -> int | None:
        if direction < 0:
            pos = bisect.bisect_left(self.events, self.selected) - 1
        else:
            pos = bisect.bisect_right(self.events, self.selected)
        return self.events[pos] if 0 <= pos < len(self.events) else None

    def interval(self, zoom: int) -> tuple[float, float]:
        row = self.rows[self.selected]
        seconds = ZOOMS[zoom][1]
        if seconds is None:
            # Local days can be 23 or 25 hours at a daylight-saving transition.
            day = datetime.combine(row.day, time())
            return day.timestamp(), (day + timedelta(days=1)).timestamp()
        last = min(self.times[-1], row.at + seconds / 2)
        return last - seconds, last

    def window_stop(self, interval: tuple[float, float]) -> int:
        start, end = interval
        # The next midnight belongs only to the following calendar day.
        split = bisect.bisect_left if end - start > 3600 else bisect.bisect_right
        return split(self.times, end)

    def closest(self, at: float) -> int:
        i = bisect.bisect_left(self.times, at)
        if i and (i == len(self.rows) or at - self.times[i - 1] < self.times[i] - at):
            return i - 1
        return i


def _line(a, start, end, color, size: float = 1.0) -> None:
    path = a.NSBezierPath.bezierPath()
    path.moveToPoint_(start)
    path.lineToPoint_(end)
    path.setLineWidth_(size)
    color.setStroke()
    path.stroke()


def render(activity: Activity, interval: tuple[float, float], metric: int, width: int, height: int):
    """Plot against wall time. Empty spans, missing metrics and sleep break the line."""
    import AppKit as a

    image = a.NSImage.alloc().initWithSize_((width, height))
    image.lockFocus()
    try:
        color = a.NSColor
        color.textBackgroundColor().colorWithAlphaComponent_(0.52).setFill()
        a.NSBezierPath.bezierPathWithRoundedRect_xRadius_yRadius_(
            ((0, 0), (width, height)), 12, 12
        ).fill()
        if not activity.rows:
            _draw_text(a, "No activity recorded yet", 12, 16, height / 2, "labelColor")
            return image
        start, end = interval
        begin = bisect.bisect_left(activity.times, start)
        stop = activity.window_stop(interval)
        rows = activity.rows[begin:stop]
        left, right, base = 58, width - 14, 33
        plot_height = height - base - 23
        _, ceiling, project = scale(
            [r.values[metric] for r in rows if r.status not in ("unknown", "sleep")], plot_height
        )
        for tick in range(3):
            y = base + tick * plot_height / 2
            _line(a, (left, y), (right, y), color.separatorColor())
            _draw_text(a, f"{tick * ceiling / 2:.3g}", 10, 8, y - 6, "labelColor")
        _draw_text(a, METRICS[metric][2], 10, 8, height - 15, "labelColor")
        for at, x in (
            (start, left),
            ((start + end) / 2, (left + right) / 2 - 16),
            (end, right - 34),
        ):
            _draw_text(a, datetime.fromtimestamp(at).strftime("%H:%M"), 11, x, 4, "labelColor")

        def xpos(at):
            return left + (at - start) / (end - start) * (right - left)

        # Aggregate the status strip per pixel so one short incident survives
        # later healthy readings in a compressed full-day view.
        strip = {}
        previous = None
        trace = a.NSBezierPath.bezierPath()
        trace.setLineWidth_(1.8)
        ink = color.controlAccentColor()
        for row in rows:
            x = xpos(row.at)
            pixel = round(x)
            if pixel not in strip or _RANK[row.status] > _RANK[strip[pixel]]:
                strip[pixel] = row.status
            value = row.values[metric]
            if value is None or row.status in ("unknown", "sleep"):
                previous = None
                continue
            point = (x, base + project(value))
            if not row.connects_to(previous):
                trace.moveToPoint_(point)
                trace.lineToPoint_((x + 1.5, point[1]))
            else:
                trace.lineToPoint_(point)
            previous = row
        ink.setStroke()
        trace.stroke()
        for x, status in strip.items():
            getattr(color, STATES[status][1])().setFill()
            a.NSRectFill(((x - 0.5, 21), (2, 6)))
        for index in activity.events:
            if begin <= index < stop:
                x = xpos(activity.times[index])
                _line(
                    a,
                    (x, base),
                    (x, height - 17),
                    color.secondaryLabelColor().colorWithAlphaComponent_(0.55),
                )
                getattr(color, STATES[activity.rows[index].status][1])().setFill()
                a.NSBezierPath.bezierPathWithOvalInRect_(((x - 3, height - 14), (6, 6))).fill()
        x = xpos(activity.times[activity.selected])
        _line(a, (x, 19), (x, height - 16), color.labelColor(), 1.6)
    finally:
        image.unlockFocus()
    return image


class ActivityPanel:
    """Interactive local chart. The search and export filters belong to the text below."""

    def __init__(self, pages, place, paragraph):
        import weakref

        from netdnsmonitor.ui_style import tip

        self.pages = weakref.proxy(pages)
        self.place = place
        self.paragraph = paragraph
        self.activity = Activity([])
        self.revision = None
        self.drawn = None
        self.follow = True
        self.interval = (0.0, 1.0)
        a = pages.a
        p = pages.timeline
        self.title = pages._label(p, "Recorded activity", 17, strong=True)
        self.caption = pages._label(
            p,
            "Select a date or move the slider. Older samples are grouped by 15 minutes.",
            13,
            muted=True,
        )
        self.zoom = pages._segments(p, "activity_zoom", "Time shown", tuple(z[0] for z in ZOOMS), 1)
        self.metric = pages._segments(
            p, "activity_metric", "Measurement", tuple(m[1] for m in METRICS), 0
        )
        self.image = a.NSImageView.alloc().init()
        self.image.setAccessibilityLabel_("Recorded activity")
        tip(
            self.image,
            "Dots mark events. The lower strip shows the state at each reading. Gaps mean no measurement.",
        )
        p.addSubview_(self.image)
        self.slider = pages._wire(
            p,
            a.NSSlider.alloc().init(),
            "activity_time",
            "Selected reading",
            "Move to the nearest recorded observation in the displayed interval.",
        )
        self.slider.setMinValue_(0)
        self.slider.setMaxValue_(1)
        self.slider.setContinuous_(True)
        self.readout = pages._label(p, "No readings yet.", 13, strong=True)
        self.legend = pages._label(
            p, "Event dots mark changes. Gaps have no measurement.", 12, muted=True
        )
        self.calendar = pages._label(p, "Last 30 days", 15, strong=True)
        self.key = pages._label(
            p,
            "· Passed   ~ Ping or slow   ! Failure\nz Asleep   ? Unknown   Blank = no data",
            12,
            muted=True,
        )
        self.weekdays = [
            pages._label(p, label, 12, muted=True)
            for label in ("Mo", "Tu", "We", "Th", "Fr", "Sa", "Su")
        ]
        for key, label, hint in (
            ("previous", "Earlier event", "Go to the previous event or change in status."),
            ("next", "Later event", "Go to the next event or change in status."),
            ("latest", "Latest", "Follow new readings as they arrive."),
        ):
            pages._button(p, "activity_" + key, label, hint)
        self.tiles = []
        for _ in range(30):
            tile = a.NSBox.alloc().init()
            tile.setBoxType_(a.NSBoxCustom)
            tile.setCornerRadius_(7)
            tile.setBorderColor_(a.NSColor.controlAccentColor())
            tile.setAccessibilityElement_(False)
            p.addSubview_(tile)
            self.tiles.append(tile)
        self.cells = [
            pages._button(p, f"activity_day_{i}", "—", "No recorded readings.") for i in range(30)
        ]
        for cell in self.cells:
            cell.setFont_(a.NSFont.systemFontOfSize_weight_(12, a.NSFontWeightMedium))
            cell.setBordered_(False)
        self._update_calendar()
        self._show_selection()

    def update(self, rows: list[dict], revision=None) -> None:
        if (
            revision is not None
            and revision == self.revision
            and self.start == date.today() - timedelta(days=29)
        ):
            return
        old = self.activity
        self.activity = Activity(rows)
        self.revision = revision
        self.drawn = None
        if not self.follow and old.rows and self.activity.rows:
            self.activity.selected = self.activity.closest(old.times[old.selected])
        self._update_calendar()
        self._show_selection()

    def _update_calendar(self) -> None:
        a = self.pages.a
        self.start = date.today() - timedelta(days=29)
        for i, cell in enumerate(self.cells):
            day = self.start + timedelta(days=i)
            index = self.activity.days.get(day)
            title = day.strftime("%A, %B %d")
            cell.setEnabled_(index is not None)
            if index is None:
                cell.setTitle_(str(day.day))
                self.tiles[i].setFillColor_(
                    a.NSColor.textBackgroundColor().colorWithAlphaComponent_(0.28)
                )
                title += " · No readings"
            else:
                row = self.activity.rows[index]
                state, color, marker = STATES[row.status]
                cell.setTitle_(f"{day.day}{marker}")
                self.tiles[i].setFillColor_(
                    getattr(a.NSColor, color)().colorWithAlphaComponent_(0.23)
                )
                title += f" · Highest observed severity · {state}"
            cell.setToolTip_(title)
            cell.setAccessibilityLabel_(title)
        self.calendar.setStringValue_(f"{self.start:%b %d} – {date.today():%b %d}  ·  Daily status")

    def _show_selection(self, *, recenter=True) -> None:
        model = self.activity
        self.slider.setEnabled_(bool(model.rows))
        for key, direction in (("previous", -1), ("next", 1)):
            self.pages.buttons["activity_" + key].setEnabled_(model.adjacent(direction) is not None)
        self.pages.buttons["activity_latest"].setEnabled_(bool(model.rows) and not self.follow)
        if not model.rows:
            text = "No activity recorded yet."
        else:
            if recenter:
                self.interval = model.interval(self.zoom.selectedSegment())
            start, end = self.interval
            row = model.rows[model.selected]
            self.slider.setDoubleValue_((row.at - start) / (end - start))
            text = row.describe()
        selected_day = model.rows[model.selected].day if model.rows else None
        for i, tile in enumerate(self.tiles):
            selected = self.start + timedelta(days=i) == selected_day
            tile.setBorderWidth_(2 if selected else 0)
        self.slider.setAccessibilityValueDescription_(text)
        self.readout.setStringValue_(text)
        self.image.setAccessibilityLabel_("Recorded activity · " + text)

    def action(self, name: str) -> None:
        model = self.activity
        if not model.rows:
            return
        if name == "activity_latest":
            self.follow = True
            model.selected = len(model.rows) - 1
        elif name in ("activity_previous", "activity_next"):
            index = model.adjacent(-1 if name == "activity_previous" else 1)
            if index is None:
                return
            self.follow = False
            model.selected = index
        elif name.startswith("activity_day_"):
            day = self.start + timedelta(days=int(name.rsplit("_", 1)[1]))
            if day not in model.days:
                return
            self.follow = False
            model.selected = model.days[day]
            self.zoom.setSelectedSegment_(2)
        elif name == "activity_time":
            self.follow = False
            start, end = self.interval
            proposed = model.closest(start + self.slider.doubleValue() * (end - start))
            low = bisect.bisect_left(model.times, start)
            high = model.window_stop(self.interval) - 1
            model.selected = min(high, max(low, proposed))
        self._show_selection(recenter=name not in ("activity_time", "activity_metric"))
        self.pages.layout()

    def layout(self, y: float, width: float) -> float:
        place = self.place
        paragraph = self.paragraph
        split = width >= 850
        w = int(width - 326 if split else width)
        place(self.title, 0, y, w, 23)
        y = paragraph(self.caption, 0, y + 23, w) + 6
        top = y
        place(self.metric, 0, y, 218, 30)
        place(self.zoom, w - 212, y, 212, 30)
        place(self.image, 0, y + 36, w, 138)
        place(self.slider, 48, y + 175, w - 54, 22)
        current = (
            w,
            self.interval,
            self.metric.selectedSegment(),
            self.activity.selected,
            self.image.effectiveAppearance().name(),
        )
        if self.drawn != current:
            image = render(self.activity, self.interval, self.metric.selectedSegment(), w, 138)
            self.image.setImage_(image)
            self.drawn = current
        y = paragraph(self.readout, 0, y + 201, w)
        y = paragraph(self.legend, 0, y + 3, w)
        y = self.pages._row(("activity_previous", "activity_next", "activity_latest"), y + 5, w)
        x = w + 18 if split else 0
        top = top if split else y
        place(self.calendar, x, top, 308, 24)
        for i, label in enumerate(self.weekdays):
            place(label, x + i * 44 + 10, top + 26, 30, 18)
        for i, button in enumerate(self.cells):
            week, weekday = divmod(i + self.start.weekday(), 7)
            place(self.tiles[i], x + 44 * weekday, top + 45 + 30 * week, 40, 27)
            place(button, x + 44 * weekday, top + 45 + 30 * week, 40, 27)
        end = paragraph(self.key, x, top + 51 + 30 * (week + 1), 308)
        return max(y, end) + 12
