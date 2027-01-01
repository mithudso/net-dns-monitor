"""Local-time history navigation and native rendering for recorded observations.

The chart shows recorded samples, independent of the incident text search.
Calendar cells show the most severe observation, never an uptime estimate.
"""

from __future__ import annotations

import bisect
import weakref
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta
from functools import cache

from netdnsmonitor.graphs import _draw_text, scale
from netdnsmonitor.incident_timeline import Event, failed_service_result
from netdnsmonitor.observations import number

METRICS = (("rtt_ms", "Latency", "ms"), ("loss_pct", "Loss", "%"), ("dns_ms", "DNS", "ms"))
LANES = (*METRICS, ("signal", "Wi-Fi", "dBm"))
LEFT, RIGHT, HEIGHT = 94, 14, 268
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
    signal: float | None = None

    def connects_to(self, previous: Reading | None) -> bool:
        """Older samples can be sparse. Never interpolate over missed checks or a new path."""
        return bool(
            previous
            and self.network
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
        for (_, label, unit), value in zip(LANES, self.measurements(), strict=True):
            fields.append(f"{label} {value:g} {unit}" if value is not None else f"{label} —")
        if self.event:
            fields.append(self.event)
        return "   ·   ".join(fields)

    def measurements(self) -> tuple[float | None, ...]:
        if self.status in ("sleep", "unknown"):
            return (None,) * len(LANES)
        return (*self.values, self.signal)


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
            number(row.get("signal"), -127, -1),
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
        self.cursor: float | None = None
        self.repair_times = [r.at for r in self.rows if r.event.startswith("Repair ·")]
        self.set_failures([], {}, {}, None)

    def set_failures(
        self,
        events: list[Event],
        aliases: dict[str, str],
        labels: dict[str, str],
        scope: str | None,
    ) -> bool:
        # A service worker can finish between two polls. Keep its own
        # timestamp without manufacturing a matching connection reading.
        failures: dict[float, list[Event]] = {}
        for event in events:
            if scope is not None and event.network != scope:
                continue
            if (
                event.service
                and failed_service_result(event.result)
                and _number(event.at, 32_503_680_000) is not None
            ):
                failures.setdefault(event.at, []).append(event)
        if (
            failures == getattr(self, "failures", None)
            and aliases == self.aliases
            and labels == self.labels
        ):
            return False
        self.labels, self.aliases = labels, aliases
        self.failures = failures
        self.failure_times = sorted(self.failures)
        self.moments = sorted(set(self.times).union(self.failures)) if self.failures else self.times
        self.stops = sorted({self.times[i] for i in self.events}.union(self.failures))
        self.failure_days = {datetime.fromtimestamp(at).date(): at for at in self.failure_times}
        return True

    @property
    def at(self) -> float:
        return self.cursor if self.cursor is not None else self.times[self.selected]

    def select(self, at: float) -> None:
        self.selected = self.closest(at) if self.times else -1
        self.cursor = at if not self.times or self.times[self.selected] != at else None

    def describe(self) -> str:
        at = self.at
        if self.cursor is None:
            row = self.rows[self.selected]
            lines = [self.labels.get(row.network, "Unidentified") + " · " + row.describe()]
        else:
            lines = [datetime.fromtimestamp(at).astimezone().strftime("%b %d · %H:%M:%S %Z")]
        failures = self.failures.get(at, [])
        for event in failures[:12]:
            name = self.labels.get(event.network, "Unidentified")
            lines.append(f"{name} · {event.describe(self.aliases)}")
        if self.cursor is not None:
            # Show the prior check only inside the same identified visit.
            i = bisect.bisect_left(self.times, at)
            prior = self.rows[i - 1] if i > 0 else None
            if (
                failures
                and prior
                and prior.network
                and prior.status not in ("unknown", "sleep")
                and at - prior.at <= 1.6 * prior.cadence
                and all(e.network == prior.network for e in failures)
            ):
                lines.append("Previous connection check · " + prior.describe())
            else:
                lines.append("No connection reading at this instant.")
        return "\n".join(lines)

    def step(self, direction: int) -> float | None:
        if not self.moments:
            return None
        pos = (
            bisect.bisect_left(self.stops, self.at) - 1
            if direction < 0
            else bisect.bisect_right(self.stops, self.at)
        )
        return self.stops[pos] if 0 <= pos < len(self.stops) else None

    def snap(self, at: float, interval: tuple[float, float], times=None) -> float:
        times = self.moments if times is None else times
        low = bisect.bisect_left(times, interval[0])
        high = self.window_stop(interval, times)
        if low == high:
            return self.at
        i = bisect.bisect_left(times, at, low, high)
        if i > low and (i == high or at - times[i - 1] < times[i] - at):
            i -= 1
        return times[i]

    def adjacent(self, direction: int) -> int | None:
        if direction < 0:
            pos = bisect.bisect_left(self.events, self.selected) - 1
        else:
            pos = bisect.bisect_right(self.events, self.selected)
        return self.events[pos] if 0 <= pos < len(self.events) else None

    def interval(self, zoom: int) -> tuple[float, float]:
        seconds = ZOOMS[zoom][1]
        if seconds is None:
            # Local days can be 23 or 25 hours at a daylight-saving transition.
            day = datetime.combine(datetime.fromtimestamp(self.at).date(), time())
            return day.timestamp(), (day + timedelta(days=1)).timestamp()
        last = self.at if self.at == self.moments[-1] else self.at + seconds / 2
        return last - seconds, last

    def window_stop(self, interval: tuple[float, float], times=None) -> int:
        start, end = interval
        # The next midnight belongs only to the following calendar day.
        split = bisect.bisect_left if end - start > 3600 else bisect.bisect_right
        return split(self.times if times is None else times, end)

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


def _track(a, rows, xs, lane, base, height, emphasized):
    """One independent scale per metric. Higher RSSI means stronger signal."""
    _, label, unit = LANES[lane]
    values = [row.measurements()[lane] for row in rows]
    if lane == 3:
        extent = "−127…0"

        def project(dbm):
            return (dbm + 127) * height / 127
    else:
        _, ceiling, project = scale(values, height)
        extent = f"0…{ceiling:.3g}"
    ink = a.NSColor.controlAccentColor() if emphasized else a.NSColor.labelColor()
    _draw_text(a, f"{label} {unit}", 11, 8, base + height - 12, "labelColor")
    if height > 22:
        has_data = any(v is not None for v in values)
        _draw_text(a, extent if has_data else "No data", 10, 8, base, "labelColor")
    trace = a.NSBezierPath.bezierPath()
    trace.setLineJoinStyle_(a.NSLineJoinStyleRound)
    trace.setLineWidth_(2.2 if emphasized else 1.4)
    previous = None
    for row, x, value in zip(rows, xs, values, strict=True):
        if value is None:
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


def render(activity: Activity, interval: tuple[float, float], metric: int, width: int, height: int):
    """One cached, wall-time plot. The native view draws the movable cursor separately."""
    import AppKit as a

    image = a.NSImage.alloc().initWithSize_((width, height))
    image.lockFocus()
    try:
        color = a.NSColor
        color.textBackgroundColor().colorWithAlphaComponent_(0.52).setFill()
        a.NSBezierPath.bezierPathWithRoundedRect_xRadius_yRadius_(
            ((0, 0), (width, height)), 12, 12
        ).fill()
        if not activity.moments:
            _draw_text(a, "No activity recorded yet", 12, 16, height / 2, "labelColor")
            return image
        start, end = interval
        begin = bisect.bisect_left(activity.times, start)
        stop = activity.window_stop(interval)
        rows = activity.rows[begin:stop]
        left, right = LEFT, width - RIGHT

        def xpos(at):
            return left + (at - start) / (end - start) * (right - left)

        xs = [xpos(row.at) for row in rows]
        step = (height - 84) / len(LANES)
        for lane in range(len(LANES)):
            y = height - 3 - (lane + 1) * step
            _line(a, (left, y), (right, y), color.separatorColor())
            if lane == metric:
                color.controlAccentColor().setFill()
                a.NSRectFill(((2, y + 3), (3, step - 6)))
            _track(a, rows, xs, lane, y + 3, step - 6, lane == metric)
        for y, label in ((70, "App failures"), (51, "Repairs"), (32, "Connection")):
            _draw_text(a, label, 11, 8, y - 7, "labelColor")
            _line(a, (left, y), (right, y), color.separatorColor())
        for at, x in (
            (start, left),
            ((start + end) / 2, (left + right) / 2 - 16),
            (end, right - 34),
        ):
            _draw_text(a, datetime.fromtimestamp(at).strftime("%H:%M"), 11, x, 4, "labelColor")

        # Keep even a brief failure in a compressed day. Each pixel in the
        # event strips needs at most one mark, regardless of probe frequency.
        strip = {}
        repairs = set()
        for row, x in zip(rows, xs, strict=True):
            pixel = round(x)
            if pixel not in strip or _RANK[row.status] > _RANK[strip[pixel]]:
                strip[pixel] = row.status
            if row.event.startswith("Repair ·"):
                repairs.add(pixel)
        for x, status in strip.items():
            getattr(color, STATES[status][1])().setFill()
            a.NSRectFill(((x - 0.5, 29), (2, 6)))
        color.systemIndigoColor().setFill()
        for x in repairs:
            a.NSRectFill(((x - 3, 48), (6, 6)))
        first = bisect.bisect_left(activity.failure_times, start)
        last = activity.window_stop(interval, activity.failure_times)
        color.systemRedColor().setFill()
        for x in {round(xpos(at)) for at in activity.failure_times[first:last]}:
            a.NSBezierPath.bezierPathWithOvalInRect_(((x - 3.5, 66.5), (7, 7))).fill()
    finally:
        image.unlockFocus()
    return image


@cache
def _chart_view():
    """Use a single PyObjC registration for every dashboard window."""
    import AppKit
    import objc

    class NDMActivityChart(AppKit.NSImageView):
        def drawRect_(self, rect):
            objc.super(NDMActivityChart, self).drawRect_(rect)
            panel = self.panel()
            if panel and panel.activity.moments:
                width, height = self.bounds().size
                x = LEFT + panel.slider.doubleValue() * (width - LEFT - RIGHT)
                _line(AppKit, (x, 21), (x, height - 4), AppKit.NSColor.labelColor(), 1.4)

        def mouseDown_(self, event):
            panel = self.panel()
            if panel and panel.slider.isEnabled():
                point = self.convertPoint_fromView_(event.locationInWindow(), None)
                span = max(1, self.bounds().size.width - LEFT - RIGHT)
                fraction = (point.x - LEFT) / span
                # Prefer the actual event when a poll and app check are so
                # close together that they fall in the same screen pixel.
                model = panel.activity
                start, end = panel.interval
                for y, times in ((70, model.failure_times), (51, model.repair_times)):
                    if times and abs(point.y - y) <= 8:
                        near = model.snap(start + fraction * (end - start), panel.interval, times)
                        target = (near - start) / (end - start)
                        if abs(target - fraction) * span <= 6:
                            fraction = target
                panel.slider.setDoubleValue_(min(1, max(0, fraction)))
                panel.pages.action("activity_time")

        def mouseDragged_(self, event):
            self.mouseDown_(event)

    return NDMActivityChart


class ActivityPanel:
    """Interactive local chart. The search and export filters belong to the text below."""

    def __init__(self, pages, place, paragraph):
        from netdnsmonitor.ui_style import tip

        self.pages = weakref.proxy(pages)
        self.place = place
        self.paragraph = paragraph
        self.activity = Activity([])
        self.revision = None
        self.drawn = None
        self.selection_day = None
        self.follow = True
        self.interval = (0.0, 1.0)
        a = pages.a
        p = pages.timeline
        self.title = pages._label(p, "Recorded activity", 17, strong=True)
        self.caption = pages._label(
            p,
            "Click the chart or move the slider. Select a measurement to highlight its trace.",
            13,
            muted=True,
        )
        self.zoom = pages._segments(p, "activity_zoom", "Time shown", tuple(z[0] for z in ZOOMS), 1)
        self.metric = pages._segments(
            p, "activity_metric", "Highlighted measurement", tuple(m[1] for m in LANES), 0
        )
        self.image = _chart_view().alloc().init()
        self.image.panel = weakref.ref(self)
        self.image.setAccessibilityLabel_("Recorded activity")
        tip(
            self.image,
            "Click or drag to select a reading. Dots mark failed application checks, squares mark repair attempts. The bottom strip shows connection status.",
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
            p,
            "● Failed app check    ■ Repair attempt    Gaps have no measurement. Older readings are grouped by 15 minutes.",
            12,
            muted=True,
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

    def update(self, rows: list[dict], revision, data: dict, scope: str | None) -> None:
        model = self.activity
        at = model.at if model.moments and not self.follow else None
        rows_changed = self.revision is None or self.revision[0] != revision[0]
        if rows_changed:
            self.activity = model = Activity(rows)
        failures_changed = model.set_failures(
            data.get("events", []), data.get("aliases", {}), data.get("labels", {}), scope
        )
        self.revision = revision
        if not (rows_changed or failures_changed) and self.start == date.today() - timedelta(
            days=29
        ):
            return
        self.drawn = None
        if model.moments:
            model.select(model.moments[-1] if at is None else at)
        self._update_calendar()
        self._show_selection()

    def _update_calendar(self) -> None:
        a = self.pages.a
        self.start = date.today() - timedelta(days=29)
        for i, cell in enumerate(self.cells):
            day = self.start + timedelta(days=i)
            index = self.activity.days.get(day)
            title = day.strftime("%A, %B %d")
            failure = day in self.activity.failure_days
            cell.setEnabled_(index is not None or failure)
            if index is None and not failure:
                cell.setTitle_(str(day.day))
                self.tiles[i].setFillColor_(
                    a.NSColor.textBackgroundColor().colorWithAlphaComponent_(0.28)
                )
                title += " · No readings"
            else:
                if index is None:
                    state, color, marker = "No connection readings", "systemGrayColor", "?"
                else:
                    state, color, marker = STATES[self.activity.rows[index].status]
                if failure:
                    state += " · Failed application check"
                    color, marker = "systemOrangeColor" if marker != "!" else color, "!"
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
        self.slider.setEnabled_(bool(model.moments))
        for key, direction in (("previous", -1), ("next", 1)):
            self.pages.buttons["activity_" + key].setEnabled_(model.step(direction) is not None)
        self.pages.buttons["activity_latest"].setEnabled_(bool(model.moments) and not self.follow)
        if not model.moments:
            text = "No activity recorded yet."
            self.slider.setDoubleValue_(0)
        else:
            if recenter:
                self.interval = model.interval(self.zoom.selectedSegment())
            start, end = self.interval
            self.slider.setDoubleValue_((model.at - start) / (end - start))
            text = model.describe()
        selected_day = datetime.fromtimestamp(model.at).date() if model.moments else None
        if self.selection_day != (self.start, selected_day):
            self.selection_day = self.start, selected_day
            for i, tile in enumerate(self.tiles):
                selected = self.start + timedelta(days=i) == selected_day
                tile.setBorderWidth_(2 if selected else 0)
        self.slider.setAccessibilityValueDescription_(text)
        self.readout.setStringValue_(text)
        self.image.setAccessibilityLabel_("Recorded activity · " + text)
        self.image.setNeedsDisplay_(True)

    def focus(self, at: float, network: str | None) -> bool:
        model = self.activity
        if not model.moments or _number(at, 32_503_680_000) is None:
            return False
        # An older incident may have rolled off the detail chart. Keep the
        # original timestamp only when evidence for this path remains nearby.
        lower = bisect.bisect_left(model.times, at - 300)
        upper = bisect.bisect_right(model.times, at + 300)
        if not (
            any(network is None or row.network == network for row in model.rows[lower:upper])
            or any(network is None or e.network == network for e in model.failures.get(at, []))
        ):
            return False
        self.follow = False
        self.zoom.setSelectedSegment_(0)
        model.select(at)
        self._show_selection()
        return True

    def action(self, name: str) -> None:
        model = self.activity
        if not model.moments:
            return
        if name == "activity_latest":
            self.follow = True
            model.select(model.moments[-1])
        elif name in ("activity_previous", "activity_next"):
            at = model.step(-1 if name == "activity_previous" else 1)
            if at is None:
                return
            self.follow = False
            model.select(at)
        elif name.startswith("activity_day_"):
            day = self.start + timedelta(days=int(name.rsplit("_", 1)[1]))
            index = model.days.get(day)
            if day in model.failure_days and (
                index is None or model.rows[index].status == "healthy"
            ):
                model.select(model.failure_days[day])
            elif index is not None:
                model.select(model.times[index])
            else:
                return
            self.follow = False
            self.zoom.setSelectedSegment_(2)
        elif name == "activity_time":
            self.follow = False
            start, end = self.interval
            model.select(
                model.snap(start + self.slider.doubleValue() * (end - start), self.interval)
            )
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
        place(self.metric, 0, y, min(w, 272), 30)
        if w < 496:
            y += 34
        place(self.zoom, w - 212, y, 212, 30)
        place(self.image, 0, y + 36, w, HEIGHT)
        place(self.slider, LEFT - 10, y + HEIGHT + 37, w - LEFT - RIGHT + 20, 22)
        current = (
            w,
            self.interval,
            self.metric.selectedSegment(),
            self.image.effectiveAppearance().name(),
        )
        if self.drawn != current:
            image = render(self.activity, self.interval, self.metric.selectedSegment(), w, HEIGHT)
            self.image.setImage_(image)
            self.drawn = current
        y = paragraph(self.readout, 0, y + HEIGHT + 63, w)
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
