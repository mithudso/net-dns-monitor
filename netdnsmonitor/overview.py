"""Native dashboard navigation and presentation. The app owns all I/O and policy.

The three pages retain their controls and independent scroll positions. A fresh
reading must never reset the history search or send a preview to a destination.
"""

from __future__ import annotations

import math
import weakref
from collections.abc import Callable
from functools import cache
from typing import Any

from netdnsmonitor import ui_style

PAGES = ("overview", "history", "diagnostics")
PERIODS = ("day", "week", "month")
SPACING = 14
BAR_HEIGHT = 54
OPTIONAL = {
    "approve_repair": (
        "Approve repair…",
        "Review the proposed change to system state before proceeding.",
    ),
    "rollback": ("Roll back…", "Review the available reversal of a previous system change."),
    "performance_check": ("Test performance", "Run a performance check and inspect its results."),
    "insights": ("Explain readings", "Explain the available readings locally."),
    "check_updates": ("Check for updates", "Check for a newer release of the direct edition."),
    "setup_done": ("Finish setup", "Dismiss this guide. You can still run checks at any time."),
}
PREVIEW_HINT = "Choose Preview to review the redacted text before export."


@cache
def _host_class():
    """Register once. Several dashboard windows can share the ObjC class."""
    import AppKit

    class NDMOverviewHost(AppKit.NSView):
        def isFlipped(self):
            return True

        def resizeSubviewsWithOldSize_(self, size):
            ref = getattr(self, "pages", None)
            if ref and (pages := ref()) is not None:
                pages.layout()

        def controlTextDidChange_(self, notification):
            if (pages := self.pages()) is not None:
                pages.filters_changed()

    return NDMOverviewHost


def _place(view, x: float, y: float, width: float, height: float) -> float:
    view.setFrame_(((x, y), (width, height)))
    return y + height


def _paragraph(view, x: float, y: float, width: float) -> float:
    # Ask the actual text cell for its wrapped height. Diagnosis and setup
    # notes often take more than one line, especially on laptop displays.
    size = view.cell().cellSizeForBounds_(((0, 0), (width, 100_000)))
    return _place(view, x, y, width, math.ceil(size.height) + 2)


def _replace(view, value: str) -> None:
    if view.string() != value:
        view.setString_(value)
        view.scrollRangeToVisible_((0, 0))


class DashboardPages:
    """The overview is a view of supplied readings, never a second classifier."""

    def __init__(
        self,
        parent,
        target,
        diagnostics,
        text_view: Callable,
        settings: bool,
        log_column: bool,
        margin: int,
        left_width: int,
    ):
        import AppKit as a

        self.a = a
        self.target = target
        self.host = _host_class().alloc().initWithFrame_(parent.bounds())
        self.host.setAutoresizingMask_(a.NSViewWidthSizable | a.NSViewHeightSizable)
        parent.addSubview_(self.host)
        self.page = "overview"
        self.buttons: dict[str, Any] = {}
        self.navigation = self._segments(
            self.host, "navigation", "Dashboard section", ("Overview", "History", "Diagnostics"), 0
        )
        self._button(self.host, "open_settings", "Settings…", "Edit monitor settings.").setHidden_(
            not settings
        )
        self.margin = margin
        self.left_width = left_width
        self.log_column = log_column
        self.diagnostics = diagnostics
        self.original_height = diagnostics.frame().size.height
        self.original_width = diagnostics.frame().size.width
        # Keep one set of controls. Reparenting the log when it moves below
        # the graphs would cost the editor its selection or first responder.
        self.original_frames = [(view, view.frame()) for view in diagnostics.subviews()]
        self.stacked: bool | None = None
        self.diagnostic_width = None
        self.scrolls = {}
        for key in PAGES:
            scroll = a.NSScrollView.alloc().initWithFrame_(parent.bounds())
            scroll.setAccessibilityLabel_(key.title())
            scroll.setHasVerticalScroller_(True)
            scroll.setHasHorizontalScroller_(key == "diagnostics")
            scroll.setAutohidesScrollers_(True)
            scroll.setDrawsBackground_(False)
            document = (
                diagnostics
                if key == "diagnostics"
                else _host_class().alloc().initWithFrame_(parent.bounds())
            )
            scroll.setDocumentView_(document)
            scroll.setHidden_(key != self.page)
            self.host.addSubview_(scroll)
            self.scrolls[key] = scroll

        self.overview = self.scrolls["overview"].documentView()
        self.timeline = self.scrolls["history"].documentView()
        self._build_summary(text_view)
        self._build_history(text_view)
        self.host.pages = weakref.ref(self)
        self.layout()

    def _wire(self, parent, control, key: str, label: str, tip: str):
        control.setIdentifier_(key)
        control.setTarget_(self.target)
        control.setAction_("invoke:")
        control.setAccessibilityLabel_(label)
        ui_style.tip(control, tip)
        parent.addSubview_(control)
        return control

    def _button(self, parent, key: str, label: str, tip: str):
        button = self.a.NSButton.alloc().init()
        button.setTitle_(label)
        ui_style.style_button(self.a, button, prominent=key in ("setup_check", "history_preview"))
        self.buttons[key] = self._wire(parent, button, key, label, tip)
        return button

    def _segments(self, parent, key: str, label: str, items: tuple[str, ...], selected: int):
        control = self.a.NSSegmentedControl.alloc().init()
        control.setSegmentCount_(len(items))
        control.setTrackingMode_(self.a.NSSegmentSwitchTrackingSelectOne)
        for i, title in enumerate(items):
            control.setLabel_forSegment_(title, i)
            control.setToolTip_forSegment_(f"Show {title.lower()}", i)
        control.setSelectedSegment_(selected)
        return self._wire(parent, control, key, label, label)

    def _label(self, parent, value: str, size: int = 14, *, strong=False, muted=False):
        a = self.a
        field = a.NSTextField.wrappingLabelWithString_(value)
        weight = a.NSFontWeightSemibold if strong else a.NSFontWeightRegular
        field.setFont_(a.NSFont.systemFontOfSize_weight_(size, weight))
        if muted:
            field.setTextColor_(a.NSColor.secondaryLabelColor())
        parent.addSubview_(field)
        return field

    def _pane(self, parent, text_view, label: str, hint: str):
        a = self.a
        view = text_view(a, a.NSMakeRect(0, 0, 460, 120))
        view.setFont_(a.NSFont.systemFontOfSize_(14))
        view.setTextContainerInset_((10, 8))
        view.setAccessibilityLabel_(label)
        view.setString_(hint)
        ui_style.tip(view, label)
        parent.addSubview_(view.enclosingScrollView())
        return view

    def _build_summary(self, text_view):
        p = self.overview
        self.updated = self._label(p, "Live overview", 13, muted=True)
        self.headline = self._label(p, "Waiting for the first reading", 27, strong=True)
        self.confidence = self._label(p, "Confidence unavailable", 14, strong=True)
        self.confidence.setTextColor_(self.a.NSColor.systemIndigoColor())
        self.why = self._label(p, "Evidence", 16, strong=True)
        self.evidence = self._label(p, "No probe results yet.")
        self.next_title = self._label(p, "Next step", 16, strong=True)
        self.next_step = self._label(p, "Check setup or open Diagnostics for more detail.")
        self.map_title = self._label(p, "Network health", 17, strong=True)
        self.nodes = []
        self._network([("This Mac", "Awaiting a reading")])
        self.setup_title = self._label(p, "Setup", 17, strong=True)
        self.setup = self._label(
            p, "Check permissions and review any steps that need your attention."
        )
        self._button(
            p, "setup_check", "Check setup", "Check permissions and show any remaining setup steps."
        )
        for key, (title, tip) in OPTIONAL.items():
            self._button(p, key, title, tip).setHidden_(True)
        self.details_title = self._label(p, "Performance and diagnostics", 17, strong=True)
        self.details = self._pane(
            p, text_view, "Performance and explanations", "No measurements yet."
        )
        self.fleet_title = self._label(p, "Fleet", 17, strong=True)
        self.fleet = self._pane(p, text_view, "Fleet status", "No fleet readings yet.")
        self._fleet_visible(False)
        self.first_run = False
        self.actions: set[str] = set()

    def _network(self, pairs):
        if len(pairs) != len(self.nodes):
            for node in self.nodes:
                for view in node:
                    view.removeFromSuperview()
            self.nodes = []
            a = self.a
            for _ in pairs:
                box = a.NSBox.alloc().init()
                box.setBoxType_(a.NSBoxCustom)
                box.setBorderWidth_(0)
                box.setCornerRadius_(12)
                box.setFillColor_(a.NSColor.textBackgroundColor().colorWithAlphaComponent_(0.52))
                self.overview.addSubview_(box)
                self.nodes.append(
                    (
                        box,
                        self._label(self.overview, "", 13, muted=True),
                        self._label(self.overview, "", 16, strong=True),
                    )
                )
        for (_, caption, status), (name, reading) in zip(self.nodes, pairs, strict=True):
            caption.setStringValue_(str(name))
            status.setStringValue_(str(reading) if reading is not None else "Not measured")

    def _fleet_visible(self, visible: bool):
        self.fleet_title.setHidden_(not visible)
        self.fleet.enclosingScrollView().setHidden_(not visible)

    def _build_history(self, text_view):
        p = self.timeline
        self.history_title = self._label(p, "Incident history", 24, strong=True)
        self.period = self._segments(
            p, "history_period", "History period", ("Day", "Week", "Month"), 1
        )
        self.query = self._wire(
            p,
            self.a.NSSearchField.alloc().init(),
            "history_search",
            "Search incidents",
            "Filter incidents by text. Press Return to apply.",
        )
        self.query.setPlaceholderString_("Search incidents")
        self.query.setSendsWholeSearchString_(True)
        self.query.setDelegate_(self.host)
        self._button(p, "history_refresh", "Refresh", "Refresh this period and search.")
        self.history_status = self._label(p, "Choose a period or search for an incident.", 13)
        self.history = self._pane(p, text_view, "Filtered incident history", "No history loaded.")
        self.preview_title = self._label(p, "Redacted export", 17, strong=True)
        self.preview = self._pane(p, text_view, "Review the redacted export", PREVIEW_HINT)
        self._button(
            p,
            "history_preview",
            "Preview",
            "Prepare redacted text from the current filter without saving it.",
        )
        self._button(
            p, "history_export", "Export…", "Export the redacted text you reviewed."
        ).setEnabled_(False)
        self.pending_preview = None
        self.reviewed = None

    def history_filters(self) -> tuple[str, str]:
        return str(self.query.stringValue()).strip(), PERIODS[self.period.selectedSegment()]

    def filters_changed(self) -> None:
        self.pending_preview = self.reviewed = None
        self.buttons["history_export"].setEnabled_(False)
        _replace(self.preview, PREVIEW_HINT)
        self.history_status.setStringValue_(
            "Filters changed. Press Return or Refresh to update results."
        )

    def show_page(self, page: str) -> None:
        self.navigation.setSelectedSegment_(PAGES.index(page))
        for name, scroll in self.scrolls.items():
            scroll.setHidden_(name != page)
        self.page = page
        if page == "history":
            self.host.window().makeFirstResponder_(self.query)
            self.target.invoke_(self.buttons["history_refresh"])

    def action(self, identifier: str) -> str | None:
        """Return the app action, or handle presentation-only updates here."""
        if identifier == "navigation":
            self.show_page(PAGES[self.navigation.selectedSegment()])
            return None
        if identifier in ("history_period", "history_search", "history_refresh"):
            self.filters_changed()
            self.history_status.setStringValue_("Reading incident history…")
            return "history_refresh"
        if identifier == "history_preview":
            self.filters_changed()
            self.pending_preview = self.history_filters()
            _replace(self.preview, "Preparing the redacted preview…")
            self.history_status.setStringValue_("Preparing preview…")
        if identifier == "history_export" and self.reviewed != self.history_filters():
            self.filters_changed()
            return None
        if identifier in self.buttons and self.buttons[identifier].isHidden():
            return None
        return identifier

    def set_overview(self, data: dict) -> None:
        # An asynchronous response belongs to the query it was built from.
        requested = data.get("preview_filters")
        if requested is not None and tuple(requested) != self.history_filters():
            data = {
                key: value
                for key, value in data.items()
                if key not in ("preview", "history", "history_status")
            }
        for key in ("headline", "updated", "evidence", "next_step", "setup", "history_status"):
            if key in data:
                getattr(self, key).setStringValue_(str(data[key] or ""))
        if "confidence" in data:
            self.confidence.setStringValue_(f"Confidence · {data['confidence'] or 'Unknown'}")
        if "first_run" in data:
            self.first_run = bool(data["first_run"])
            self.setup_title.setStringValue_("Get started" if self.first_run else "Setup")
        if "actions" in data:
            self.actions = set(data["actions"] or ())
        for name in OPTIONAL:
            self.buttons[name].setHidden_(
                name not in self.actions or (name == "setup_done" and not self.first_run)
            )
        if "network" in data:
            self._network(data["network"] or [("This Mac", "No recent reading")])
        if "fleet" in data:
            self._fleet_visible(data["fleet"] is not None)
            _replace(self.fleet, str(data["fleet"] or "No fleet readings yet."))
        for key in ("details", "history"):
            if key in data:
                _replace(getattr(self, key), str(data[key] or "No results."))
        if "preview" in data:
            current = self.history_filters()
            text = data["preview"] if self.pending_preview == current else None
            self.reviewed = current if text else None
            self.pending_preview = None
            self.buttons["history_export"].setEnabled_(bool(text))
            _replace(self.preview, str(text or PREVIEW_HINT))
        self.layout()

    def layout(self) -> None:
        width, height = self.host.bounds().size
        if width <= 0 or height <= BAR_HEIGHT:
            return
        _place(self.navigation, 0, 10, 338, 33)
        _place(self.buttons["open_settings"], width - 115, 10, 115, 33)
        for name, scroll in self.scrolls.items():
            _place(scroll, 0, BAR_HEIGHT, width, height - BAR_HEIGHT)
            # Leave room for an always-visible scrollbar on non-overlay systems.
            gutter = (
                self.a.NSScroller.scrollerWidthForControlSize_scrollerStyle_(
                    self.a.NSControlSizeRegular, scroll.scrollerStyle()
                )
                if scroll.scrollerStyle() == self.a.NSScrollerStyleLegacy
                else 0
            )
            available = width - gutter
            if name == "diagnostics":
                self._layout_diagnostics(available)
            else:
                bottom = (
                    self._layout_summary(available)
                    if name == "overview"
                    else self._layout_history(available, height - BAR_HEIGHT)
                )
                scroll.documentView().setFrameSize_(
                    (available, max(bottom + 16, height - BAR_HEIGHT))
                )

    def _layout_diagnostics(self, width):
        # Keep the raster plots centered at their native size. Stack the log
        # when both minimum column widths no longer fit. At the very smallest
        # sizes the horizontal scroller exposes the full diagnostic canvas.
        if self.diagnostic_width == width:
            return
        self.diagnostic_width = width
        left = self.left_width - 2 * self.margin
        right = self.original_width - self.left_width - self.margin
        stacked = self.log_column and width < left + self.margin + right
        reset_scroll = self.stacked != stacked
        self.stacked = stacked
        height = self.original_height
        available = max(width, left, right)
        self.diagnostics.setFrameSize_((available, height * (2 if stacked else 1)))
        for view, frame in self.original_frames:
            log = frame.origin.x >= self.left_width
            if log:
                start = 0 if stacked else left + self.margin
                scale = (available - start) / right
                x = start + (frame.origin.x - self.left_width) * scale
            else:
                scale = available / left if stacked or not self.log_column else 1
                x = (frame.origin.x - self.margin) * scale
            y = frame.origin.y + (height if stacked and not log else 0)
            _place(view, x, y, frame.size.width * scale, frame.size.height)
        if reset_scroll:
            self.diagnostics.scrollPoint_((0, self.diagnostics.frame().size.height))

    def _row(self, names, y, width):
        x = 0
        for name in names:
            button = self.buttons[name]
            if button.isHidden():
                continue
            w = max(116, math.ceil(button.fittingSize().width) + 14)
            if x + w > width:
                y += 40
                x = 0
            _place(button, x, y, w, 32)
            x += w + 8
        return y + 44 if x else y

    def _layout_network(self, y, width):
        y = _paragraph(self.map_title, 0, y, width) + 9
        cols = min(len(self.nodes), max(1, int(width / 174)))
        w = math.floor((width - SPACING * (cols - 1)) / cols)
        for start in range(0, len(self.nodes), cols):
            bottom = y
            row = self.nodes[start : start + cols]
            for i, (_, caption, status) in enumerate(row):
                x = i * (w + SPACING) + 12
                line = _paragraph(caption, x, y + 10, w - 24)
                bottom = max(bottom, _paragraph(status, x, line + 3, w - 24))
            for i, (box, _, _) in enumerate(row):
                _place(box, i * (w + SPACING), y, w, bottom - y + 10)
            y = bottom + 10 + SPACING
        return y

    def _layout_setup(self, y, width):
        y = _paragraph(self.setup_title, 0, y, width)
        y = _paragraph(self.setup, 0, y + 4, width)
        return self._row(("setup_check", "setup_done", "check_updates"), y + 9, width)

    def _layout_summary(self, width):
        y = _paragraph(self.updated, 0, 0, width)
        y = _paragraph(self.headline, 0, y + 3, width)
        y = _paragraph(self.confidence, 0, y + 5, width) + 18
        split = width >= 820
        col = math.floor((width - SPACING) / 2) if split else width
        left = _paragraph(self.why, 0, y, col)
        left = _paragraph(self.evidence, 0, left + 5, col)
        x = col + SPACING if split else 0
        right = _paragraph(self.next_title, x, y if split else left + 12, col)
        right = _paragraph(self.next_step, x, right + 5, col)
        y = self._row(
            ("approve_repair", "rollback", "insights", "performance_check"),
            max(left, right) + 12,
            width,
        )
        if self.first_run:
            y = self._layout_setup(y + 6, width)
        y = self._layout_network(y + 6, width)
        fleet = not self.fleet_title.isHidden()
        w = col if fleet else width
        top = _paragraph(self.details_title, 0, y + 6, w)
        bottom = _place(self.details.enclosingScrollView(), 0, top + 6, w, 154)
        if fleet:
            top = _paragraph(self.fleet_title, x, y + 6 if split else bottom + 14, col)
            bottom = _place(self.fleet.enclosingScrollView(), x, top + 6, col, 154)
        return bottom if self.first_run else self._layout_setup(bottom + 18, width)

    def _layout_history(self, width, height):
        _place(self.history_title, 0, 0, width, 36)
        _place(self.query, 0, 46, width - 365, 30)
        _place(self.period, width - 355, 45, 240, 32)
        _place(self.buttons["history_refresh"], width - 105, 45, 105, 32)
        y = _paragraph(self.history_status, 0, 85, width) + 10
        split = width >= 900
        w = math.floor((width - SPACING) / 2) if split else width
        pane = max(230, height - y - 18) if split else max(180, (height - y - 80) // 2)
        bottom = _place(self.history.enclosingScrollView(), 0, y, w, pane)
        x = w + SPACING if split else 0
        y = y if split else bottom + SPACING
        _place(self.preview_title, x, y, w - 214, 32)
        _place(self.buttons["history_preview"], x + w - 210, y, 100, 32)
        _place(self.buttons["history_export"], x + w - 100, y, 100, 32)
        return _place(
            self.preview.enclosingScrollView(), x, y + 42, w, pane - 42 if split else pane
        )
