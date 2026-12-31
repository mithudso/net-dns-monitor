"""Exercise both client boundaries without loading the model or touching a catalog."""

import asyncio
import hashlib
import json
import sqlite3
from pathlib import Path
from queue import Queue
from types import SimpleNamespace

import pytest

from .__main__ import build_server, main
from .ui import MAX_PREVIEW, Requests, make_controller, preview


def _hit(path: Path) -> dict:
    return {
        "path": str(path),
        "line": 2,
        "end": 2,
        "mode": "exact",
        "revision": hashlib.sha256(path.read_bytes()).hexdigest(),
        "excerpt": "answer",
    }


def test_search_output(tmp_path, capsys):
    path = tmp_path / "hello.txt"
    path.write_text("first\nanswer\n")
    hit = dict(_hit(path), excerpt="hello\x1b[2J\n\u202eanswer")

    def search(state, query, mode, scope, limit):
        assert (state, query, mode, scope, limit) == (
            tmp_path.resolve(),
            "answer",
            "exact",
            str(tmp_path.resolve()),
            3,
        )
        return {"hits": [hit], "status": "Partial"}

    backend = SimpleNamespace(search=search)
    argv = [
        "--state",
        str(tmp_path),
        "search",
        "answer",
        "--mode",
        "exact",
        "--scope",
        str(tmp_path),
        "--limit",
        "3",
    ]
    assert main(argv, backend) == 0
    out = capsys.readouterr().out
    assert str(path) + ":2" in out and "Partial" in out and "answer" in out
    assert "\x1b" not in out and "\u202e" not in out
    assert main([*argv, "--json"], backend) == 0
    assert json.loads(capsys.readouterr().out)["hits"] == [hit]


def test_commands(tmp_path, capsys):
    root = tmp_path.resolve()
    calls = []
    backend = SimpleNamespace(
        status=lambda _: {"pending": 3},
        pause=lambda *args: calls.append(args),
        run=lambda *args: calls.append(args),
    )
    argv = ["--state", str(root)]
    assert main([*argv, "status", "--json"], backend) == 0
    assert json.loads(capsys.readouterr().out) == {"pending": 3}
    for cmd in ("pause", "resume"):
        assert main([*argv, cmd], backend) == 0
    assert main([*argv, "daemon", "--root", str(root), "--canary", str(root)], backend) == 0
    assert calls == [(root, True), (root, False), (root, root, root)]


@pytest.mark.parametrize(
    "argv", [["mcp"], ["mcp", "--scope", ""], ["search", " "], ["search", "x", "--limit", "0"]]
)
def test_bad_cli(argv):
    with pytest.raises(SystemExit) as exc:
        main(argv, SimpleNamespace())
    assert exc.value.code == 2


def test_private_error(capsys):
    def fail(state):
        raise OSError("sensitive")

    assert main(["status", "--json"], SimpleNamespace(status=fail)) == 1
    captured = capsys.readouterr()
    assert "sensitive" not in captured.out + captured.err
    assert "OSError" in json.loads(captured.out)["error"]


class _Server:
    def __init__(self, name):
        self.tools = {}

    def tool(self):
        def add(fn):
            self.tools[fn.__name__] = fn
            return fn

        return add


def test_mcp_limits_fields_and_scope(tmp_path):
    root = tmp_path.resolve() / "public"
    root.mkdir()
    good = root / "safe.txt"
    other = root.parent / "other"
    good.write_text("first\nanswer")
    other.write_text("first\nprivate")
    link = root / "link"
    link.symlink_to(other)

    def lookup(state, query, mode, scope, limit):
        assert (scope, query, mode, limit) == (str(root), "find", "hybrid", 10)
        return {
            "hits": [dict(_hit(good), aliases=[str(other)]), _hit(other), _hit(link)],
            "status": "private",
        }

    server = build_server(tmp_path, root, lookup, _Server)
    assert list(server.tools) == ["search_workspace"]
    call = server.tools["search_workspace"]
    assert call("find")["hits"] == [_hit(good)]
    assert "private" not in call("find")["status"]
    assert call("find", limit=21)["hits"] == []
    assert call("x" * 513)["hits"] == []
    assert call("find", mode="write")["hits"] == []
    root.rename(tmp_path / "old")
    root.mkdir()
    assert call("find")["status"] == "Search unavailable."


def test_mcp_real_registration(tmp_path):
    fastmcp = pytest.importorskip("fastmcp")

    async def check():
        server = build_server(tmp_path, tmp_path.resolve(), None, fastmcp.FastMCP)
        tools = await server.list_tools()
        assert [tool.name for tool in tools] == ["search_workspace"]
        assert set(tools[0].parameters["properties"]) == {"query", "mode", "limit"}

    asyncio.run(check())


@pytest.fixture
def metadata(tmp_path):
    state = tmp_path.resolve()
    info = state.stat()
    db = sqlite3.connect(state / "catalog.sqlite")
    db.execute("CREATE TABLE meta(k TEXT PRIMARY KEY,v TEXT)")
    db.executemany(
        "INSERT INTO meta VALUES(?,?)",
        [("root", str(state)), ("identity", f"{info.st_dev}:{info.st_ino}"), ("canary", "")],
    )
    db.commit()
    db.close()
    return state


def test_preview_handles_utf16_stale_and_large_files(tmp_path, metadata):
    path = tmp_path.resolve() / "unicode.txt"
    path.write_text("😀\nanswer")
    hit = _hit(path)
    assert preview(metadata, hit) == ("😀\nanswer", 3)
    path.write_text("different\nvalue")
    assert "File changed" in preview(metadata, hit)[0]
    path.write_bytes(b"a" * (MAX_PREVIEW + 1))
    assert preview(metadata, _hit(path)) == ("answer", 0)
    assert preview(metadata, dict(hit, revision="")) == ("answer", 0)


def test_preview_rechecks_new_ignore_rule(metadata):
    pytest.importorskip("pathspec")
    path = metadata / "sample.txt"
    path.write_text("hello\nworld")
    hit = _hit(path)
    (metadata / ".gitignore").write_text("sample.txt\n")
    assert "File changed" in preview(metadata, hit)[0]


def test_keyboard_window_and_preview(tmp_path, metadata):
    pytest.importorskip("AppKit")
    path = tmp_path.resolve() / "hello.txt"
    path.write_text("first\nanswer")
    controller = make_controller(metadata, str(tmp_path), None)
    assert controller.field.accessibilityLabel() == "Search query"
    controller.showResults_({"hits": [_hit(path)], "status": "Current"})
    assert controller.table.selectedRow() == 0
    assert "1 result" in controller.status.stringValue()
    controller.openMatch_(None)
    assert controller.source.selectedRange().location == 6
    assert controller.source.string() == "first\nanswer"
    controller.cancelOperation_(None)
    assert controller.status.toolTip() == controller.status.stringValue()
    assert controller.table.numberOfRows() == 0
    assert not controller.open.isEnabled()

    controller.showResults_({"hits": [_hit(path)], "status": "Current"})
    controller.controlTextDidChange_(None)
    assert controller.status.toolTip() == "Press Return to search."
    controller.field.setStringValue_("new query")
    controller.requests.submit = lambda work: None
    controller.submit_(None)
    assert controller.status.toolTip() == "Searching…"


def test_only_latest_completion_renders():
    queued = Queue()
    results = []
    client = Requests(lambda *args: queued.put(args), results.append)
    client.submit(lambda: "discard")
    client.submit(lambda: "obsolete")
    client.submit(lambda: "latest")
    for _ in range(2):
        callback, version, data = queued.get(timeout=3)
        callback(version, data)
    assert results == ["latest"]
    client.submit(lambda: "ignored")
    client.cancel()
    callback, version, data = queued.get(timeout=3)
    callback(version, data)
    assert results == ["latest"]
