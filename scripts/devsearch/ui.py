"""Native keyboard search. No GUI or encoder modules are loaded for text clients."""

import contextlib
import sqlite3
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .content import LIMIT as MAX_PREVIEW

MODES = ("hybrid", "exact", "name", "symbol")


def count_label(count: int) -> str:
    return f"{count} result" if count == 1 else f"{count} results"


def display_text(value: str) -> str:
    """Neutralize terminal escapes, fake result lines and directional controls."""
    return "".join(c if c.isprintable() else " " for c in value)


def location(hit: dict) -> str:
    suffix = f":{hit['line']}" if hit.get("line") else ""
    return display_text(hit["path"]) + suffix


def preview(state: Path, hit: dict) -> tuple[str, int]:
    """Read only a regular, non-linked file with matching content, never execute it."""
    from . import content
    from .catalog import connection, safe_read

    fallback = (display_text(hit["excerpt"]), 0)
    if not hit.get("revision"):
        return fallback
    try:
        # Policy can change between selection and opening. Use the same pinned
        # traversal, ignore rules and screening as the service for this read.
        with contextlib.closing(connection(state)) as db:
            meta = dict(db.execute("SELECT k,v FROM meta"))
        root = Path(meta["root"])
        identity = root.stat()
        if f"{identity.st_dev}:{identity.st_ino}" != meta["identity"]:
            raise ValueError
        rel = Path(hit["path"]).relative_to(root)
        if ".." in rel.parts or root.resolve(strict=True) != root:
            raise ValueError
        info = content.inspect_path(root, str(rel))
        if info.st_size > MAX_PREVIEW:
            return fallback
        kind, data = safe_read(root, str(rel), content.signature(info))
        if kind != "current" or content.digest(data) != hit["revision"]:
            return ("File changed. Search again.", 0)
        text = data.decode("utf-8")
    except (OSError, KeyError, RuntimeError, ValueError, sqlite3.Error):
        return ("Preview unavailable. Search again.", 0)
    # Cocoa ranges count UTF-16 code units, including surrogate pairs.
    prefix = "".join(text.splitlines(keepends=True)[: max(0, hit["line"] - 1)])
    return text, len(prefix.encode("utf-16-le")) // 2


class Requests:
    """One worker, at most one queued request. Ignore obsolete completions."""

    def __init__(self, dispatch: Callable, render: Callable) -> None:
        self.dispatch = dispatch
        self.render = render
        self.version = 0
        self.busy = False
        self.pending = None

    def cancel(self) -> None:
        self.version += 1
        self.pending = None

    def submit(self, work: Callable) -> None:
        self.cancel()
        if self.busy:
            self.pending = work
            return
        self.busy = True
        version = self.version

        def execute() -> None:
            try:
                result = work()
            except Exception:  # noqa: BLE001 - no backend exception details in the palette
                result = {"hits": [], "status": "Search unavailable. Check worker status."}
            self.dispatch(self.complete, version, result)

        threading.Thread(target=execute, daemon=True).start()

    def complete(self, version: int, result: dict) -> None:
        self.busy = False
        if version == self.version:
            self.render(result)
        if self.pending:
            self.submit(self.pending)


def make_controller(state: Path, scope: str, search: Callable) -> Any:
    import AppKit as a
    from PyObjCTools import AppHelper

    app = a.NSApplication.sharedApplication()
    rect = a.NSMakeRect
    wide = a.NSViewWidthSizable
    top = a.NSViewMinYMargin

    class DevSearchController(a.NSObject):
        def start(self) -> None:
            self.hits = []
            self.requests = Requests(AppHelper.callAfter, self.showResults_)
            self.window = a.NSWindow.alloc().initWithContentRect_styleMask_backing_defer_(
                rect(0, 0, 860, 580),
                a.NSWindowStyleMaskTitled
                | a.NSWindowStyleMaskClosable
                | a.NSWindowStyleMaskResizable,
                a.NSBackingStoreBuffered,
                False,
            )
            window = self.window
            window.setReleasedWhenClosed_(False)
            window.setTitle_("DevSearch")
            window.setContentMinSize_((680, 480))
            window.setDelegate_(self)
            view = window.contentView()

            def add(item: Any, frame: Any, label: str, mask: int) -> Any:
                item.setFrame_(frame)
                item.setAutoresizingMask_(mask)
                item.setAccessibilityLabel_(label)
                item.setToolTip_(label)
                view.addSubview_(item)
                return item

            def button(name: str, action: str, x: int, width: int) -> Any:
                item = a.NSButton.buttonWithTitle_target_action_(name, self, action)
                return add(item, rect(x, 12, width, 32), name, 0)

            title = "Scope  " + (display_text(scope) or "All indexed projects")
            add(a.NSTextField.labelWithString_(title), rect(18, 544, 824, 22), title, wide | top)
            self.field = add(
                a.NSTextField.alloc().init(), rect(18, 505, 588, 30), "Search query", wide | top
            )
            self.field.setPlaceholderString_("Enter a query, then press Return")
            self.field.setFont_(a.NSFont.systemFontOfSize_(16))
            self.field.setTarget_(self)
            self.field.setAction_("submit:")
            self.field.setDelegate_(self)
            self.mode = add(
                a.NSPopUpButton.alloc().init(),
                rect(614, 505, 128, 30),
                "Match mode",
                top | a.NSViewMinXMargin,
            )
            self.mode.addItemsWithTitles_([x.title() for x in MODES])
            self.mode.setTarget_(self)
            self.mode.setAction_("submit:")
            add(
                a.NSButton.buttonWithTitle_target_action_("Search", self, "submit:"),
                rect(748, 504, 96, 32),
                "Search",
                top | a.NSViewMinXMargin,
            )
            self.status = add(
                a.NSTextField.labelWithString_("Return to search. Arrow keys select a match."),
                rect(18, 473, 824, 24),
                "Search status",
                wide | top,
            )
            results = add(
                a.NSScrollView.alloc().init(), rect(18, 250, 824, 218), "Matches", wide | top
            )
            results.setHasVerticalScroller_(True)
            results.setHasHorizontalScroller_(True)
            self.table = a.NSTableView.alloc().initWithFrame_(results.bounds())
            for key, title, width in (("mode", "Match", 98), ("path", "Location", 700)):
                col = a.NSTableColumn.alloc().initWithIdentifier_(key)
                col.setTitle_(title)
                col.setWidth_(width)
                self.table.addTableColumn_(col)
            self.table.setAccessibilityLabel_("Search results")
            self.table.setDelegate_(self)
            self.table.setDataSource_(self)
            self.table.setTarget_(self)
            self.table.setDoubleAction_("openMatch:")
            self.table.setRowHeight_(25)
            results.setDocumentView_(self.table)

            scroll = add(
                a.NSScrollView.alloc().init(),
                rect(18, 54, 824, 184),
                "Source preview",
                wide | a.NSViewHeightSizable,
            )
            scroll.setHasVerticalScroller_(True)
            self.source = a.NSTextView.alloc().initWithFrame_(scroll.bounds())
            self.source.setEditable_(False)
            self.source.setRichText_(False)
            self.source.setAccessibilityLabel_("Read-only source preview")
            self.source.setAutoresizingMask_(wide)
            self.source.setVerticallyResizable_(True)
            self.source.textContainer().setWidthTracksTextView_(True)
            scroll.setDocumentView_(self.source)
            self.size = 14
            self.zoom_(None)
            self.open = button("Preview line  ⌘O", "openMatch:", 15, 160)
            self.copy = button("Copy location  ⌘L", "copyLocation:", 180, 169)
            button("Cancel  Esc", "cancelOperation:", 362, 125).setKeyEquivalent_("\x1b")
            self.tableViewSelectionDidChange_(None)
            self.field.setNextKeyView_(self.table)
            self.table.setNextKeyView_(self.source)
            self.source.setNextKeyView_(self.mode)
            self.mode.setNextKeyView_(self.field)
            menu = a.NSMenu.alloc().init()
            for title, entries in (
                ("DevSearch", [("Quit", "terminate:", "q")]),
                (
                    "Edit",
                    [
                        ("Cut", "cut:", "x"),
                        ("Copy", "copy:", "c"),
                        ("Paste", "paste:", "v"),
                        ("Select All", "selectAll:", "a"),
                    ],
                ),
                (
                    "Search",
                    [
                        ("Focus search", "focus:", "f"),
                        ("Preview line", "openMatch:", "o"),
                        ("Copy location", "copyLocation:", "l"),
                        ("Larger text", "zoom:", "="),
                        ("Smaller text", "zoom:", "-"),
                    ],
                ),
            ):
                submenu = a.NSMenu.alloc().initWithTitle_(title)
                menu.addItemWithTitle_action_keyEquivalent_(title, None, "").setSubmenu_(submenu)
                for text, action, key in entries:
                    entry = submenu.addItemWithTitle_action_keyEquivalent_(text, action, key)
                    if title == "Search":
                        entry.setTarget_(self)
            app.setMainMenu_(menu)
            window.center()
            window.makeFirstResponder_(self.field)

        def zoom_(self, sender: Any) -> None:
            if sender:
                self.size = min(
                    30, max(12, self.size + (2 if sender.keyEquivalent() == "=" else -2))
                )
            self.source.setFont_(a.NSFont.userFixedPitchFontOfSize_(self.size))
            for column in self.table.tableColumns():
                column.dataCell().setFont_(a.NSFont.systemFontOfSize_(self.size))
            self.table.setRowHeight_(self.size + 10)
            self.table.reloadData()

        def windowWillClose_(self, notification: Any) -> None:
            self.requests.cancel()
            app.stop_(None)

        def focus_(self, sender: Any) -> None:
            self.window.makeFirstResponder_(self.field)
            self.field.selectText_(None)

        def cancelOperation_(self, sender: Any) -> None:
            self.requests.cancel()
            self.showResults_({"hits": [], "status": "Canceled."})
            self.focus_(None)

        def setStatus_(self, text: str) -> None:
            self.status.setStringValue_(text)
            self.status.setToolTip_(text)

        def controlTextDidChange_(self, notification: Any) -> None:
            self.requests.cancel()
            self.hits = []
            self.table.reloadData()
            self.tableViewSelectionDidChange_(None)
            self.setStatus_("Press Return to search.")

        def submit_(self, sender: Any) -> None:
            query = str(self.field.stringValue())
            self.controlTextDidChange_(None)
            if not query.strip():
                return
            self.setStatus_("Searching…")
            mode = MODES[self.mode.indexOfSelectedItem()]
            self.requests.submit(lambda: search(state, query, mode, scope, 20))

        def showResults_(self, data: dict) -> None:
            self.hits = data["hits"]
            self.table.reloadData()
            summary = f"{count_label(len(self.hits))}. {display_text(data['status'])}"
            self.setStatus_(summary)
            if self.hits:
                self.table.selectRowIndexes_byExtendingSelection_(
                    a.NSIndexSet.indexSetWithIndex_(0), False
                )
                self.table.scrollRowToVisible_(0)
                self.window.makeFirstResponder_(self.table)
            self.tableViewSelectionDidChange_(None)
            with contextlib.suppress(Exception):
                a.NSAccessibilityPostNotificationWithUserInfo(
                    self.window,
                    a.NSAccessibilityAnnouncementRequestedNotification,
                    {
                        a.NSAccessibilityAnnouncementKey: summary,
                        a.NSAccessibilityPriorityKey: a.NSAccessibilityPriorityMedium,
                    },
                )

        def numberOfRowsInTableView_(self, table: Any) -> int:
            return len(self.hits)

        def tableView_objectValueForTableColumn_row_(
            self, table: Any, column: Any, row: int
        ) -> str:
            hit = self.hits[row]
            return location(hit) if column.identifier() == "path" else display_text(hit["mode"])

        def selection(self) -> dict | None:
            row = self.table.selectedRow()
            return self.hits[row] if 0 <= row < len(self.hits) else None

        def tableViewSelectionDidChange_(self, notification: Any) -> None:
            hit = self.selection()
            self.source.setString_(hit["excerpt"] if hit else "")
            self.open.setEnabled_(bool(hit and hit.get("revision")))
            self.copy.setEnabled_(bool(hit))

        def openMatch_(self, sender: Any) -> None:
            hit = self.selection()
            if hit:
                text, offset = preview(state, hit)
                self.source.setString_(text)
                self.source.setSelectedRange_((offset, 0))
                self.source.scrollRangeToVisible_((offset, 0))
                self.window.makeFirstResponder_(self.source)

        def copyLocation_(self, sender: Any) -> None:
            if hit := self.selection():
                board = a.NSPasteboard.generalPasteboard()
                board.clearContents()
                board.setString_forType_(location(hit), a.NSPasteboardTypeString)
                self.setStatus_("Location copied.")

    controller = DevSearchController.alloc().init()
    controller.start()
    return controller


def palette(state: Path, scope: str, search: Callable) -> None:
    import AppKit as a

    app = a.NSApplication.sharedApplication()
    app.setActivationPolicy_(a.NSApplicationActivationPolicyRegular)
    controller = make_controller(state, scope, search)
    controller.window.makeKeyAndOrderFront_(None)
    app.activateIgnoringOtherApps_(True)
    app.run()
