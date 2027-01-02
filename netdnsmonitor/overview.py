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

from netdnsmonitor import freeze_tags, ui_style
from netdnsmonitor.activity_chart import ActivityPanel
from netdnsmonitor.health_panel import HealthPanel
from netdnsmonitor.monitoring_profiles import TEST_BUTTONS

PAGES = ("overview", "history", "diagnostics")
PERIODS = ("day", "week", "month")
SPACING = 14
BAR_HEIGHT = 54
RECOVERY = ("choose_observe", "choose_assist", "choose_automatic", "choose_resilient")
OPTIONAL = {
    "test_again": (
        "Test again",
        "Compare internet and DNS checks and retry affected applications without repairing anything.",
    ),
    "view_incident": (
        "View incident",
        "Open the first current application incident in History. Review before exporting.",
    ),
    "view_freeze": (
        "View this freeze",
        "Review your last completed freeze, label the affected app and compare the readings.",
    ),
    "mark_stall": (
        "I'm having a problem",
        "Start a reported freeze and capture the surrounding readings. Shortcut ⌃⌥⌘F when available.",
    ),
    "working_again": (
        "Working again",
        "End your reported freeze. Scheduled checks determine recovery separately. Shortcut ⌃⌥⌘F when available.",
    ),
    "what_happened": (
        "What just happened?",
        "Review the last few minutes of readings on this Mac.",
    ),
    "profile_trust": ("Trust this network…", "Review trust and sharing for this network."),
    "profile_private": (
        "Keep private",
        "Stop trusting this network for automatic actions and sharing.",
    ),
    "choose_observe": ("Observe", "Run checks without changing network settings."),
    "choose_assist": ("Assist", "Ask before each proposed repair."),
    "choose_automatic": ("Automatic", "Allow eligible repairs but keep network switching manual."),
    "choose_resilient": (
        "Resilient",
        "Allow eligible repairs and configured automatic network switching.",
    ),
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
                pages.replay.selectItemAtIndex_(0)
                pages.buttons["focus_incident"].setHidden_(True)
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
        ui_style.style_button(self.a, button, prominent=key in ("test_again", "history_preview"))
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
            # The secondary system ink can wash out against glass. Fade
            # the view so the text color still follows appearance changes.
            field.setTextColor_(a.NSColor.labelColor())
            field.setAlphaValue_(0.8)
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

    def _card(self):
        a = self.a
        box = a.NSBox.alloc().init()
        box.setBoxType_(a.NSBoxCustom)
        box.setBorderWidth_(0)
        box.setCornerRadius_(13)
        box.setFillColor_(a.NSColor.textBackgroundColor().colorWithAlphaComponent_(0.54))
        self.overview.addSubview_(box)
        return box

    def _build_summary(self, text_view):
        p = self.overview
        self.current_title = self._label(p, "Current status", 17, strong=True)
        self.app_health = self._label(p, "", 15, strong=True)
        self.monitoring_profiles = self._label(p, "", 14)
        for key in TEST_BUTTONS:
            self._button(
                p,
                key,
                "Test profile",
                "Check only this profile’s dependencies and permitted services. No repairs or alerts.",
            ).setHidden_(True)
        self.retest = self._label(p, "", 14)
        self.current_incident = None
        self.completed_freeze = None
        self.freeze_summary = self._label(p, "", 15)
        self.freeze_summary.setHidden_(True)
        self.path_title = self._label(p, "Connection estimates · network path only", 14, muted=True)
        self.power = self._label(p, "", 13, muted=True)
        self.readiness = [self._label(p, "", 14, strong=True) for _ in range(4)]
        self.rating_detail = self._label(p, "", 13)
        self.rating_detail.setHidden_(True)
        self._button(
            p,
            "toggle_readiness",
            "Show estimates",
            "Explain the four network readiness estimates and their limits.",
        )
        self.installation = self._label(p, "", 14)
        self._button(
            p,
            "installation_check",
            "Installation health",
            "Check this copy, startup settings and other installations locally.",
        )
        self.changed_title = self._label(p, "What changed?", 17, strong=True)
        self._button(
            p,
            "open_history",
            "Review incidents",
            "Open History to replay an interruption or review a report.",
        )
        self.updated = self._label(p, "Live overview", 13, muted=True)
        self.headline = self._label(p, "Waiting for the first reading", 27, strong=True)
        self.confidence = self._label(p, "Confidence unavailable", 14, strong=True)
        self.confidence.setTextColor_(self.a.NSColor.systemIndigoColor())
        self.forecast = self._label(p, "", 14, strong=True)
        self.recap = self._label(p, "", 15)
        self.diagnosis_box = self._card()
        self.next_box = self._card()
        self.problem_title = self._label(p, "What's wrong?", 17, strong=True)
        self.advice_title = self._label(p, "What should I do?", 17, strong=True)
        self.cause = self._label(p, "", 15, strong=True)
        self.reasoning = self._label(p, "", 14)
        self.reasoning.setHidden_(True)
        self._button(
            p,
            "toggle_reasoning",
            "Show reasoning",
            "Show supporting observations, conflicting signals and limitations.",
        )
        for view in (
            *self.readiness,
            self.app_health,
            self.monitoring_profiles,
            self.retest,
            self.path_title,
            self.power,
            self.installation,
            self.cause,
            self.buttons["toggle_reasoning"],
            self.buttons["toggle_readiness"],
        ):
            view.setHidden_(True)
        self._button(
            p, "toggle_evidence", "Hide evidence", "Expand or collapse the diagnostic observations."
        )
        self._button(p, "toggle_advice", "Hide next step", "Expand or collapse the next step.")
        self._button(
            p,
            "toggle_comparisons",
            "Show changes",
            "Compare readings before and after recorded actions.",
        )
        self.comparisons = self._label(p, "", 14)
        self.comparisons.setHidden_(True)
        self.buttons["toggle_comparisons"].setHidden_(True)
        self.services = self._label(p, "", 14)
        self.profile_status = self._label(p, "", 14, strong=True)
        for v in (self.forecast, self.recap, self.services, self.profile_status):
            v.setHidden_(True)
        self.evidence = self._label(p, "No probe results yet.")
        self.next_step = self._label(p, "Check setup or open Diagnostics for more detail.")
        self.map_title = self._label(p, "Network health", 17, strong=True)
        self.auxiliary = self._label(p, "", 13, muted=True)
        self.nodes: list[tuple] = []
        self._network([("This Mac", "Awaiting a reading")])
        self.setup_title = self._label(p, "Setup", 17, strong=True)
        self.setup = self._label(
            p, "Check permissions and review any steps that need your attention."
        )
        self.mode_title = self._label(p, "Recovery on this network", 14, strong=True)
        self.mode_title.setHidden_(True)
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
        # Nearby Macs and the standby service provide context. They are not
        # hops in the monitored path, so do not connect them to its arrows.
        extras = {"LAN peers", "Backup"}
        other = [f"{name} · {reading or 'No reading'}" for name, reading in pairs if name in extras]
        self.auxiliary.setStringValue_("     |     ".join(other))
        self.auxiliary.setHidden_(not other)
        pairs = [(name, reading) for name, reading in pairs if name not in extras]
        if not pairs:
            pairs = [("This Mac", "No reading")]
        if len(pairs) != len(self.nodes):
            for node in self.nodes:
                for view in node:
                    view.removeFromSuperview()
            self.nodes = [
                (
                    self._card(),
                    self._label(self.overview, "", 13, muted=True),
                    self._label(self.overview, "", 15, strong=True),
                    self._label(self.overview, "→", 15, strong=True),
                )
                for _ in pairs
            ]
        for (box, caption, status, arrow), (name, reading) in zip(self.nodes, pairs, strict=True):
            caption.setStringValue_(str(name))
            text = str(reading) if reading is not None else "Not measured"
            status.setStringValue_(text)
            color = self.a.NSColor
            tint = {
                "Passed": color.systemGreenColor,
                "Failed": color.systemRedColor,
                "Ping failed": color.systemOrangeColor,
                "Ping answered": color.systemGreenColor,
            }.get(text)
            box.setFillColor_(
                tint().colorWithAlphaComponent_(0.13)
                if tint
                else color.textBackgroundColor().colorWithAlphaComponent_(0.54)
            )
            arrow.setTextColor_(color.secondaryLabelColor())
            arrow.setAccessibilityElement_(False)

    def _fleet_visible(self, visible: bool):
        self.fleet_title.setHidden_(not visible)
        self.fleet.enclosingScrollView().setHidden_(not visible)

    def _build_history(self, text_view):
        p = self.timeline
        self.history_title = self._label(p, "Connection history", 24, strong=True)
        self.activity = ActivityPanel(self, _place, _paragraph)
        self.health = HealthPanel(self, text_view, _place, _replace)
        self.incident_title = self._label(p, "Incidents and reports", 17, strong=True)
        self.replay = self._wire(
            p,
            self.a.NSPopUpButton.alloc().initWithFrame_pullsDown_(((0, 0), (220, 32)), False),
            "history_replay",
            "Replay an incident",
            "Choose an application incident, connection interruption or capture. Preview and export follow this selection.",
        )
        self._button(
            p, "focus_incident", "Show on timeline", "Zoom to the selected incident."
        ).setHidden_(True)
        self.tag_key = None
        self.app_label = self._label(p, "Affected app", 13, strong=True)
        self.app_name = self._wire(
            p,
            self.a.NSComboBox.alloc().init(),
            "tag_freeze",
            "Affected app",
            "Optional local app name. Clear the name and save to remove it. Never included in exports.",
        )
        self.app_name.addItemsWithObjectValues_(list(freeze_tags.SUGGESTIONS))
        self.app_name.setCompletes_(True)
        self.app_name.setPlaceholderString_("Choose or type a name")
        self._button(p, "save_freeze_tag", "Save app", "Store this label on this Mac only.")
        self._show_tag(None)
        self.markers = []
        self._captures([])
        self.period = self._segments(
            p, "history_period", "History period", ("Day", "Week", "Month"), 1
        )
        # NSSearchField can recreate its private buttons after layout, losing
        # their help. Own both controls so their labels and tips survive resizing.
        self.query = self._wire(
            p,
            self.a.NSTextField.alloc().init(),
            "history_search",
            "Search incidents",
            "Search by app, profile, stage, network, local date (YYYY-MM-DD) or incident type. Press Return to apply.",
        )
        self.query.setPlaceholderString_("App, stage, network or date")
        self.query.setBezelStyle_(self.a.NSTextFieldRoundedBezel)
        self.query.setDelegate_(self.host)
        self._button(p, "history_clear", "Clear search", "Show all incidents in this period.")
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
        pdf = self._button(p, "export_pdf", "Save PDF…", "Save the reviewed summary as a PDF.")
        pdf.setHidden_(True)
        pdf.setEnabled_(False)
        self.pending_preview = None
        self.reviewed = None

    def _marker(self):
        i = self.replay.indexOfSelectedItem()
        return self.markers[i] if 0 <= i < len(self.markers) else None

    def _show_tag(self, tag):
        self.tag_key = tag[0] if tag else None
        self.app_name.setStringValue_(tag[1] if tag else "")
        for view in (self.app_label, self.app_name, self.buttons["save_freeze_tag"]):
            view.setHidden_(not tag)

    def _captures(self, entries):
        previous = self._marker()
        self.capture_query = str(self.query.stringValue()).strip() if hasattr(self, "query") else ""
        self.markers = self.health._choices(
            self.replay,
            {
                None: "All matching incidents"
                if self.capture_query
                else "All incidents in this period",
                **dict(entries),
            },
            previous,
            "Show the recorded evidence for this selection.",
        )
        self.replay.setEnabled_(bool(entries))
        self.buttons["focus_incident"].setHidden_(self._marker() is None)
        if previous != self._marker():
            self.filters_changed()

    def history_filters(self) -> tuple:
        pair = str(self.query.stringValue()).strip(), PERIODS[self.period.selectedSegment()]
        if self._marker() is not None:
            return (*pair, self.health.scope, self._marker())
        return (*pair, self.health.scope) if self.health.scope else pair

    def filters_changed(self) -> None:
        if self.tag_key and self._marker() != self.tag_key[0]:
            self._show_tag(None)
        self.pending_preview = self.reviewed = None
        self.buttons["history_export"].setEnabled_(False)
        self.buttons["export_pdf"].setEnabled_(False)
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

    def select_overview(self) -> None:
        self.show_page("overview")
        self.overview.scrollPoint_((0, 0))

    def select_incident(self, marker, name, network) -> None:
        """Use the original saved marker, even if the current network differs."""
        self._show_tag(None)
        self.filters_changed()
        self.health.network.selectItemAtIndex_(
            self.health.keys.index(network) if network in self.health.keys else 0
        )
        self.health.refresh()
        self.period.setSelectedSegment_(2)
        self.query.setStringValue_("")
        self._captures([(marker, name)])
        self.replay.selectItemAtIndex_(1)
        self.buttons["focus_incident"].setHidden_(False)
        self.show_page("history")
        self.health.focus_incident(marker[0] if isinstance(marker, tuple) else marker, network)
        self.timeline.scrollPoint_((0, max(0, self.incident_title.frame().origin.y - 10)))

    def action(self, identifier: str) -> str | None:
        """Return the app action, or handle presentation-only updates here."""
        if identifier == "view_freeze":
            if self.completed_freeze and not self.buttons[identifier].isHidden():
                self.select_incident(*self.completed_freeze)
            return None
        if identifier == "tag_freeze":
            # Selecting a suggestion is an edit. Only Save app commits it.
            return None
        if identifier == "view_incident":
            if not self.current_incident or self.buttons[identifier].isHidden():
                return None
            self.select_incident(*self.current_incident)
            return None
        if identifier == "focus_incident":
            marker = self._marker()
            if marker is not None:
                at = marker[0] if isinstance(marker, tuple) else marker
                if self.health.focus_incident(at):
                    self.timeline.scrollPoint_((0, 0))
                else:
                    self.history_status.setStringValue_(
                        "No detailed chart readings near this incident."
                    )
            return None
        if identifier == "open_history":
            self.show_page("history")
            self.timeline.scrollPoint_((0, max(0, self.incident_title.frame().origin.y - 10)))
            return None
        if identifier in ("history_search", "history_period", "history_clear", "health_network"):
            self.replay.selectItemAtIndex_(0)
            self.buttons["focus_incident"].setHidden_(True)
        if identifier == "history_replay":
            # Replay the search that populated this list, ignoring unsubmitted edits.
            self.query.setStringValue_(self.capture_query)
            marker = self._marker()
            self.buttons["focus_incident"].setHidden_(marker is None)
            if marker is not None:
                self.health.focus_incident(marker[0] if isinstance(marker, tuple) else marker)
            _replace(self.history, "Reading recorded evidence…")
            identifier = "history_refresh"
        if identifier.startswith("activity_"):
            self.activity.action(identifier)
            self.health.refresh()
            return None
        if identifier == "health_weekly":
            self.health.open_weekly_incident()
            return None
        if identifier.startswith("health_"):
            if identifier == "health_network":
                self.filters_changed()
                self.activity.follow = True
                _replace(self.history, "Updating incident search…")
            self.health.refresh()
            self.layout()
            if identifier == "health_network":
                return "history_refresh"
            return None
        if identifier in (
            "toggle_evidence",
            "toggle_advice",
            "toggle_comparisons",
            "toggle_readiness",
            "toggle_reasoning",
        ):
            button = self.buttons[identifier]
            if button.isHidden():
                return None
            view, what = {
                "toggle_evidence": (self.evidence, "evidence"),
                "toggle_readiness": (self.rating_detail, "estimates"),
                "toggle_reasoning": (self.reasoning, "reasoning"),
                "toggle_advice": (self.next_step, "next step"),
                "toggle_comparisons": (self.comparisons, "changes"),
            }[identifier]
            view.setHidden_(not view.isHidden())
            title = ("Show " if view.isHidden() else "Hide ") + what
            button.setTitle_(title)
            button.setAccessibilityLabel_(title)
            self.layout()
            return None
        if identifier == "navigation":
            self.show_page(PAGES[self.navigation.selectedSegment()])
            return None
        if identifier == "history_clear":
            self.query.setStringValue_("")
            identifier = "history_refresh"
        if identifier in ("history_period", "history_search", "history_refresh"):
            self.filters_changed()
            self.history_status.setStringValue_("Reading incident history…")
            return "history_refresh"
        if identifier == "history_preview":
            self.filters_changed()
            self.pending_preview = self.history_filters()
            _replace(self.preview, "Preparing the redacted preview…")
            self.history_status.setStringValue_("Preparing preview…")
        if (
            identifier in ("history_export", "export_pdf")
            and self.reviewed != self.history_filters()
        ):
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
                if key not in ("preview", "history", "history_status", "captures", "freeze_tag")
            }
        if "captures" in data:
            self._captures(data["captures"])
        if "freeze_tag" in data:
            tag = data["freeze_tag"]
            self._show_tag(tag if tag and self._marker() == tag[0][0] else None)
        if "completed_freeze" in data:
            self.completed_freeze = data["completed_freeze"]
        if "current_incident" in data:
            self.current_incident = data["current_incident"]
        if "retesting" in data:
            self.buttons["test_again"].setEnabled_(not data["retesting"])
        if "setup_enabled" in data:
            self.buttons["setup_check"].setEnabled_(data["setup_enabled"])
        if "profile_tests" in data:
            names = data["profile_tests"]
            for i, key in enumerate(TEST_BUTTONS):
                button = self.buttons[key]
                button.setHidden_(i >= len(names))
                button.setEnabled_(data.get("profile_tests_enabled", False))
                title = f"Test {names[i]}" if i < len(names) else "Test profile"
                button.setTitle_(title)
                button.setAccessibilityLabel_(title)
        if "readiness" in data:
            self.path_title.setHidden_(False)
            details = [
                "Estimated from recent checks. These scores cannot measure bandwidth or guarantee app performance."
            ]
            for view, (title, score, confidence, detail) in zip(
                self.readiness, data["readiness"], strict=True
            ):
                value = "Waiting" if score is None else f"{score}/100"
                affected = data.get("affected", {}).get(title)
                if affected:
                    view.setStringValue_(f"{title} · Check failed\n{affected}")
                    details.append(
                        f"{title} · {affected} endpoint check failed. Path estimate · {value}"
                    )
                else:
                    view.setStringValue_(f"{title} · {value}\n{confidence} confidence")
                view.setToolTip_(detail)
                view.setHidden_(False)
                if score is not None:
                    details.append(f"{title} · {detail}")
                elif detail not in details:
                    details.append(detail)
            self.buttons["toggle_readiness"].setHidden_(False)
            self.rating_detail.setStringValue_("\n".join(details))
        if "reasoning" in data:
            self.reasoning.setStringValue_(data["reasoning"])
            self.buttons["toggle_reasoning"].setHidden_(not data["reasoning"])
        if self.health.scope and "history_status" in data:
            # The name is for this local label only. The reviewed report stays redacted.
            data = {
                **data,
                "history_status": f"{self.health.network.titleOfSelectedItem()} · {data['history_status']}",
            }
        for key in ("headline", "updated", "evidence", "next_step", "setup", "history_status"):
            if key in data:
                getattr(self, key).setStringValue_(str(data[key] or ""))
        if "samples" in data:
            self.health.update(
                data["samples"] or [], data.get("review_data", {}), data.get("sample_revision")
            )
        for key in (
            "app_health",
            "freeze_summary",
            "monitoring_profiles",
            "retest",
            "forecast",
            "profile_status",
            "services",
            "recap",
            "comparisons",
            "cause",
            "power",
            "installation",
        ):
            if key in data:
                view = getattr(self, key)
                text = str(data[key] or "")
                view.setStringValue_(text)
                if key == "comparisons":
                    self.buttons["toggle_comparisons"].setHidden_(not text)
                    if not text:
                        view.setHidden_(True)
                        self.buttons["toggle_comparisons"].setTitle_("Show changes")
                        self.buttons["toggle_comparisons"].setAccessibilityLabel_("Show changes")
                else:
                    view.setHidden_(not text)
        if "confidence" in data:
            self.confidence.setStringValue_(f"Confidence · {data['confidence'] or 'Unknown'}")
        if "first_run" in data:
            self.first_run = bool(data["first_run"])
            self.setup_title.setStringValue_("Get started" if self.first_run else "Setup")
        if "actions" in data:
            self.actions = set(data["actions"] or ())
        self.buttons["export_pdf"].setHidden_("export_pdf" not in self.actions)
        self.mode_title.setHidden_(self.actions.isdisjoint(RECOVERY))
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
            self.buttons["export_pdf"].setEnabled_(bool(text))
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
            if name in TEST_BUTTONS:
                w = min(w, width)
            if x + w > width:
                y += 40
                x = 0
            _place(button, x, y, w, 32)
            x += w + 8
        return y + 44 if x else y

    def _layout_network(self, y, width):
        y = _paragraph(self.map_title, 0, y, width) + 9
        gap = 22
        cols = min(len(self.nodes), max(1, int(width / 146)))
        w = math.floor((width - gap * (cols - 1)) / cols)
        for start in range(0, len(self.nodes), cols):
            bottom = y
            row = self.nodes[start : start + cols]
            for i, (_, caption, status, _) in enumerate(row):
                x = i * (w + gap) + 10
                line = _paragraph(caption, x, y + 10, w - 20)
                bottom = max(bottom, _paragraph(status, x, line + 3, w - 20))
            for i, (box, _, _, arrow) in enumerate(row):
                _place(box, i * (w + gap), y, w, bottom - y + 10)
                arrow.setHidden_(i == len(row) - 1)
                if not arrow.isHidden():
                    _place(arrow, i * (w + gap) + w + 2, (y + bottom) / 2 - 5, gap - 2, 22)
            y = bottom + 10 + SPACING
        for field in (self.auxiliary, self.services):
            if not field.isHidden():
                y = _paragraph(field, 0, y, width) + 8
        return y

    def _layout_setup(self, y, width):
        y = _paragraph(self.setup_title, 0, y, width)
        if not self.profile_status.isHidden():
            y = _paragraph(self.profile_status, 0, y + 4, width)
        y = _paragraph(self.setup, 0, y + 4, width)
        y = self._row(
            ("setup_check", "installation_check", "profile_trust", "profile_private"), y + 9, width
        )
        if not self.installation.isHidden():
            y = _paragraph(self.installation, 0, y + 4, width) + 10
        if not self.mode_title.isHidden():
            y = _paragraph(self.mode_title, 0, y + 4, width)
            y = self._row(RECOVERY, y + 6, width)
        return self._row(("setup_done", "check_updates"), y, width)

    def _layout_summary(self, width):
        y = _paragraph(self.current_title, 0, 0, width)
        y = _paragraph(self.updated, 0, y + 4, width)
        y = _paragraph(self.headline, 0, y + 3, width)
        if not self.app_health.isHidden():
            y = _paragraph(self.app_health, 0, y + 4, width)
        y = _paragraph(self.confidence, 0, y + 5, width) + 8
        if not self.forecast.isHidden():
            y = _paragraph(self.forecast, 0, y, width) + 8
        if not self.freeze_summary.isHidden():
            y = _paragraph(self.freeze_summary, 0, y, width) + 8
        y = self._row(
            (
                "test_again",
                "view_freeze",
                "view_incident",
                "what_happened",
                "mark_stall",
                "working_again",
                "approve_repair",
                "rollback",
                "insights",
                "performance_check",
            ),
            y,
            width,
        )
        if not self.retest.isHidden():
            y = _paragraph(self.retest, 0, y, width) + 9
        if not self.monitoring_profiles.isHidden():
            y = _paragraph(self.monitoring_profiles, 0, y, width) + 9
            y = self._row(TEST_BUTTONS, y, width)
        if not self.readiness[0].isHidden():
            y = _paragraph(self.path_title, 0, y, width) + 5
            columns = 4 if width >= 760 else 2
            cell = math.floor(width / columns)
            for i in range(0, 4, columns):
                y = (
                    max(
                        _paragraph(view, j * cell, y, cell - 8)
                        for j, view in enumerate(self.readiness[i : i + columns])
                    )
                    + 8
                )
            y = self._row(("toggle_readiness",), y, width)
            if not self.rating_detail.isHidden():
                y = _paragraph(self.rating_detail, 0, y, width) + 10
        split = width >= 820
        col = math.floor((width - SPACING) / 2) if split else width
        x = col + SPACING if split else 0

        def section(key, field, origin, top):
            problem = key == "toggle_evidence"
            heading = self.problem_title if problem else self.advice_title
            bottom = _paragraph(heading, origin + 12, top + 10, col - 24)
            if problem and not self.cause.isHidden():
                bottom = _paragraph(self.cause, origin + 12, bottom + 6, col - 24)
            bottom = _place(self.buttons[key], origin + 10, bottom + 6, 155, 30)
            if not field.isHidden():
                bottom = _paragraph(field, origin + 12, bottom + 6, col - 24)
            if problem and not self.buttons["toggle_reasoning"].isHidden():
                bottom = _place(self.buttons["toggle_reasoning"], origin + 10, bottom + 6, 160, 30)
                if not self.reasoning.isHidden():
                    bottom = _paragraph(self.reasoning, origin + 12, bottom + 6, col - 24)
            return bottom + 12

        left = section("toggle_evidence", self.evidence, 0, y)
        top = y if split else left + 10
        right = section("toggle_advice", self.next_step, x, top)
        _place(self.diagnosis_box, 0, y, col, (max(left, right) if split else left) - y)
        _place(self.next_box, x, top, col, (max(left, right) if split else right) - top)
        y = _paragraph(self.changed_title, 0, max(left, right) + 14, width) + 6
        if not self.recap.isHidden():
            y = _paragraph(self.recap, 0, y, width) + 8
        y = self._row(("toggle_comparisons", "open_history"), y, width)
        if not self.power.isHidden():
            y = _paragraph(self.power, 0, y, width) + 6
        if not self.comparisons.isHidden():
            y = _paragraph(self.comparisons, 0, y, width) + 8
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
        _place(self.history_title, 0, 0, width / 2, 36)
        y = self.activity.layout(42, width)
        y = self.health.layout(y, width)
        y = _paragraph(self.incident_title, 0, y, width) + 6
        focus = self.buttons["focus_incident"]
        if not focus.isHidden():
            _place(focus, width - 172, y, 172, 32)
        y = _place(self.replay, 0, y, width if focus.isHidden() else width - 180, 32) + 6
        if not self.app_name.isHidden():
            _place(self.app_label, 0, y + 5, 105, 24)
            _place(self.app_name, 108, y + 2, width - 234, 30)
            y = _place(self.buttons["save_freeze_tag"], width - 116, y, 116, 32) + 6
        stacked = width < 680
        search_width = width if stacked else width - 365
        _place(self.query, 0, y + 1, search_width - 130, 30)
        _place(self.buttons["history_clear"], search_width - 120, y, 120, 32)
        if stacked:
            y += 40
        _place(self.period, 0 if stacked else width - 355, y, 240, 32)
        _place(self.buttons["history_refresh"], width - 105, y, 105, 32)
        y = _paragraph(self.history_status, 0, y + 40, width) + 10
        split = width >= 900
        w = math.floor((width - SPACING) / 2) if split else width
        pane = max(230, height - y - 18) if split else max(180, (height - y - 80) // 2)
        bottom = _place(self.history.enclosingScrollView(), 0, y, w, pane)
        x = w + SPACING if split else 0
        y = y if split else bottom + SPACING
        _place(self.preview_title, x, y, w, 25)
        for i, name in enumerate(("history_preview", "history_export", "export_pdf")):
            _place(self.buttons[name], x + 120 * i, y + 28, 116, 32)
        return _place(
            self.preview.enclosingScrollView(), x, y + 68, w, pane - 68 if split else pane
        )
