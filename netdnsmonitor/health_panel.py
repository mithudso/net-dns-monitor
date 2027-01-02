"""History controls for local events, service response times and weekly reports."""

from __future__ import annotations

from bisect import bisect_right
from datetime import date, datetime

from netdnsmonitor import incident_timeline
from netdnsmonitor.graphs import _draw_text
from netdnsmonitor.repair_history import repair_summary

_PAGE = 100


def response_chart(a, points, width):
    """One bar per measured hour. Missing hours have no bar."""
    image = a.NSImage.alloc().initWithSize_((width, 108))
    image.lockFocus()
    try:
        peak = max((v for v in points if v is not None), default=0)
        _draw_text(a, f"Hourly mean · highest {peak:,.1f} ms", 12, 6, 89, "labelColor")
        _draw_text(a, "7 days ago", 11, 6, 3, "labelColor")
        _draw_text(a, "Now", 11, width - 36, 3, "labelColor")
        step = (width - 12) / len(points)
        a.NSColor.systemIndigoColor().setFill()
        for i, value in enumerate(points):
            if value is not None:
                a.NSRectFill(
                    ((6 + i * step, 21), (max(1, step - 0.7), max(2, 64 * value / max(1, peak))))
                )
    finally:
        image.unlockFocus()
    return image


def scoped_rows(rows, scope):
    if scope is None:
        return rows
    result = []
    skipped = False
    for r in rows:
        if r.get("network") == scope:
            result.append(r)
            skipped = False
        else:
            if not skipped and result:
                # End continuity immediately, even when a service check
                # arrives before the next ordinary poll on this network.
                result[-1] = dict(result[-1], cadence=0)
            skipped = True
    return result


class HealthPanel:
    def __init__(self, pages, text_view, place, replace):
        self.pages, self.place, self.replace = pages, place, replace
        parent = pages.timeline
        a = pages.a
        self.tabs = pages._segments(
            parent,
            "health_tab",
            "Review connection history",
            ("Timeline", "Apps", "Networks", "Weekly"),
            0,
        )

        def picker(key, label, tip):
            button = a.NSPopUpButton.alloc().initWithFrame_pullsDown_(((0, 0), (180, 32)), False)
            return pages._wire(parent, button, key, label, tip)

        self.network = picker(
            "health_network",
            "Network for checks and export",
            "Filter the chart, timeline, application measurements and provider report.",
        )
        self.service = picker(
            "health_service",
            "Application response time",
            "Select a service for seven days of hourly response times.",
        )
        self.weekly = picker(
            "health_weekly",
            "Review a weekly application incident",
            "Select a confirmed application incident from the latest comparison to review its saved evidence.",
        )
        self._weekly_source = None
        self._weekly_scope = None
        self._weekly_offset = 0
        self._weekly_entries = []
        self.chart = a.NSImageView.alloc().init()
        self.chart.setToolTip_(
            "Response times in milliseconds, including redirects and access challenges. Blank hours have no timed responses."
        )
        parent.addSubview_(self.chart)
        self.view = pages._pane(parent, text_view, "Local health history", "Waiting for readings.")
        self.data = {}
        self.rows = []
        self.keys = []
        self.tokens = []
        self.points = []
        self.drawn = self.revision = self.merged = None
        self.update([], {}, None)

    @property
    def scope(self):
        i = self.network.indexOfSelectedItem()
        return self.keys[i] if 0 <= i < len(self.keys) else None

    @staticmethod
    def _choices(control, mapping, previous, tip):
        titles = list(mapping.values())
        if list(control.itemTitles()) != titles:
            control.removeAllItems()
            control.addItemsWithTitles_(titles)
            for item in control.itemArray():
                item.setToolTip_(tip)
        control.selectItemAtIndex_(list(mapping).index(previous) if previous in mapping else 0)
        return list(mapping)

    def update(self, rows, data, revision):
        # Without a revision, invalidate once per snapshot, never per
        # mouse movement. Unchanged chart data can be shared for the drag.
        self.rows, self.data = rows, data
        self.revision = revision if revision is not None else object()
        self.events_revision = data.get("revision") or object()
        previous = self.scope
        self.keys = self._choices(
            self.network,
            {None: "All networks", **data.get("labels", {})},
            previous,
            "Show checks and prepare reports for this selection.",
        )
        if previous != self.scope:
            self.pages.filters_changed()
        index = self.service.indexOfSelectedItem()
        token = self.tokens[index] if 0 <= index < len(self.tokens) else None
        self.tokens = self._choices(
            self.service,
            data.get("aliases") or {None: "No services selected"},
            token,
            "Show response times for this service.",
        )
        self.service.setEnabled_(bool(data.get("aliases")))
        self.refresh()

    def refresh(self):
        revision = (
            (self.revision, self.scope),
            self.events_revision,
            tuple(self.data.get("aliases", {}).items()),
            tuple(self.data.get("labels", {}).items()),
            date.today(),
        )
        if revision != self.pages.activity.revision:
            self.pages.activity.update(
                scoped_rows(self.rows, self.scope), revision, self.data, self.scope
            )
        self.points = []
        tab = self.tabs.selectedSegment()
        if tab == 0:
            text = self._timeline()
        elif tab == 1:
            text = self._applications()
        elif tab == 2:
            text = "\n\n".join(
                filter(
                    None,
                    (
                        "All networks · last 7 days",
                        self.data.get("comparison") or "Waiting for measurements.",
                        repair_summary(self.data.get("repairs", {}), self.scope),
                        self.data.get("current_health"),
                    ),
                )
            )
        else:
            text = self.data.get("weekly") or "Weekly reports are off or waiting for measurements."
            self._weekly_choices()
        self.replace(self.view, text)

    def _weekly_choices(self) -> None:
        """Bound the native menu without dropping older links from either week."""
        source = self.data.get("weekly_links", ())
        scope = self.scope
        if source is not self._weekly_source or scope != self._weekly_scope:
            self._weekly_source, self._weekly_scope = source, scope
            self._weekly_offset = 0
            self._weekly_items = [m for m in source if scope is None or m.network == scope]
        labels = self.data.get("labels", {})
        names = self.data.get("aliases", {})
        total = len(self._weekly_items)
        start = self._weekly_offset
        entries = {None: f"Review incident ({total})…" if total else "No application incidents"}
        if start:
            entries["newer"] = "Newer incidents…"
        for i, marker in enumerate(self._weekly_items[start : start + _PAGE], start + 1):
            name = names.get(marker.service, "Archived service")
            network = labels.get(marker.network, "Network")
            stamp = datetime.fromtimestamp(marker.confirmed_at)
            entries[marker] = f"{i} · {name} · {stamp:%b %d %H:%M:%S} · {network}"
        if total > start + _PAGE:
            entries["older"] = "Older incidents…"
        self._weekly_entries = self._choices(
            self.weekly, entries, None, "Open the incident confirmed at this local time."
        )
        self.weekly.setEnabled_(bool(total))

    def open_weekly_incident(self) -> None:
        index = self.weekly.indexOfSelectedItem()
        if self.tabs.selectedSegment() != 3 or not 0 < index < len(self._weekly_entries):
            return
        item = self._weekly_entries[index]
        if item in ("older", "newer"):
            self._weekly_offset += _PAGE if item == "older" else -_PAGE
            self._weekly_choices()
        elif self.scope in (None, item.network):
            self.pages.select_incident(item, self.weekly.titleOfSelectedItem(), item.network)

    def focus_incident(self, at: float, network: str | None = None) -> bool:
        """Focus a replay without changing the report or its reviewed filters."""
        if self.scope is not None and network not in (None, self.scope):
            return False
        if not self.pages.activity.focus(at, network or self.scope):
            return False
        self.tabs.setSelectedSegment_(0)
        self.refresh()
        self.pages.layout()
        return True

    def _timeline(self):
        d = self.data
        cache = self.pages.activity.revision
        if self.merged != cache:
            events = incident_timeline.describe_history(
                self.rows,
                d.get("events", []),
                d.get("aliases", {}),
                self.scope,
                d.get("labels", {}),
            )
            self.lines = [text for _, text in events]
            self.times = [at for at, _ in events]
            self.merged = cache
        activity = self.pages.activity
        if not self.lines:
            return "No recorded changes here. Choose a different network or wait for a reading."
        if activity.follow or not activity.activity.moments:
            return (
                "Latest changes first · move the chart slider to explore earlier events.\n"
                + "\n".join(reversed(self.lines[-120:]))
            )
        at = activity.activity.at
        i = bisect_right(self.times, at)
        nearby = [*self.lines[max(0, i - 3) : i], "— Selected reading —", *self.lines[i : i + 30]]
        return "\n".join(nearby)

    def _applications(self):
        d = self.data
        status = d.get("alert_status")
        alerts = (
            f"Service alerts now · {status.label} · {status.detail}"
            if status
            else "Alerts after two regular failures · "
            + ("On" if d.get("alerts") else "Off · change in Settings")
        )
        if not d.get("aliases"):
            return (
                f"Choose application checks in Settings to start tracking response times.\n{alerts}"
            )
        if d.get("stat_scope") != self.scope:
            return f"Loading application history…\n{alerts}"
        selected = self.tokens[self.service.indexOfSelectedItem()]
        label = d.get("labels", {}).get(
            self.scope, "All networks" if self.scope is None else "Unidentified"
        )
        lines = [f"{label} · last 7 days", alerts]
        modes = {
            "regular": "Regular",
            "diagnostic": "Diagnostic",
            "legacy": "Older checks · sampling mode unknown",
        }
        services = sorted(d["aliases"].items(), key=lambda item: item[0] != selected)
        for token, title in services:
            stats = d.get("stats", {}).get(token)
            if not stats:
                lines.append(f"{title} · no recorded checks")
                continue
            groups = stats.get("groups")
            if not groups:
                good, total = stats["passed"], stats["total"]
                groups = {
                    "legacy": {
                        "counts": {
                            "passed": good,
                            "failed": total - good,
                            "unavailable": stats["unknown"],
                        },
                        "points": stats["points"],
                        "timings": {},
                    }
                }
            for kind, mode in modes.items():
                group = groups.get(kind)
                if not group:
                    continue
                summary = incident_timeline.outcome_summary(group["counts"])
                lines.append(f"{title} · {mode} · {summary}")
                if token != selected:
                    continue
                values = [v for v in group["points"] if v is not None]
                if values and not self.points:
                    self.points = group["points"]
                    lines.append(
                        f"Chart · {values[0]:g} ms in 1 measured hour"
                        if len(values) == 1
                        else f"Chart · hourly means {min(values):.1f}–{max(values):.1f} ms across {len(values)} hours"
                    )
                for key in ("elapsed", "dns_ms", "tcp_ms", "tls_ms", "http_ms"):
                    timing = group["timings"].get(key)
                    if timing:
                        stage = "Response" if key == "elapsed" else key[:-3].upper()
                        n = timing["count"]
                        lines.append(
                            f"{stage} · median {timing['median']:.1f} ms · p95 {timing['p95']:.1f} ms · {n} reading{'s' if n != 1 else ''}"
                        )
        lines.append(
            "Response includes HTTP replies. Each stage counts completed measurements only. The 95th percentile (p95) shows slower readings."
        )
        return "\n".join(lines)

    def layout(self, y, width):
        self.place(self.network, width - min(240, width / 2), 2, min(240, width / 2), 32)
        apps = self.tabs.selectedSegment() == 1
        weekly = self.tabs.selectedSegment() == 3
        self.place(self.tabs, 0, y, min(width, 355), 32)
        self.service.setHidden_(not apps)
        self.weekly.setHidden_(not weekly)
        if apps or weekly:
            stacked = width < 580
            x = 0 if stacked else 365
            if stacked:
                y += 36
            self.place(self.weekly if weekly else self.service, x, y, min(width - x, 270), 32)
        y += 38
        self.chart.setHidden_(not self.points)
        if self.points:
            key = (int(width), tuple(self.points))
            if key != self.drawn:
                self.chart.setImage_(response_chart(self.pages.a, self.points, int(width)))
                self.drawn = key
            self.chart.setAccessibilityLabel_(
                "Seven days of hourly means in milliseconds. Range in application history."
            )
            y = self.place(self.chart, 0, y, width, 108) + 4
        return self.place(self.view.enclosingScrollView(), 0, y, width, 162) + 18
