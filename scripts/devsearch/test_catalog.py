"""Exercise the private catalog with synthetic files, never an encoder or a real root."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from . import content
from .catalog import Catalog, safe_read


@pytest.fixture
def catalog(tmp_path: Path) -> Iterator[Catalog]:
    state = tmp_path / "store"
    root = tmp_path / "workspace"
    state.mkdir()
    (root / "project").mkdir(parents=True)
    writer = Catalog(state, root, None)
    try:
        yield writer
    finally:
        writer.db.close()


def _drain(cat: Catalog) -> None:
    with cat.db:
        while batch := cat.pending():
            for row in batch:
                cat.process(row)


def _scan(cat: Catalog, epoch: int) -> None:
    with cat.db:
        list(cat.walk("", epoch))
    _drain(cat)


def _count(cat: Catalog, word: str) -> int:
    return cat.db.execute("SELECT COUNT(*) FROM ft WHERE ft MATCH ?", (word,)).fetchone()[0]


def test_tail_edit_with_same_size_and_restored_timestamp(catalog: Catalog) -> None:
    p = "project/late.py"
    source = catalog.root / p
    prefix = "# ordinary example\n" * 250
    assert len(prefix) > 4000
    source.write_text(prefix + "def beforeedit(): pass\n")
    st = source.stat()
    _scan(catalog, 1)
    assert _count(catalog, "beforeedit") == 1
    previous = catalog.db.execute("SELECT sig FROM files WHERE p=?", (p,)).fetchone()[0]
    source.write_text(prefix + "def secondedit(): pass\n")
    os.utime(source, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert source.stat().st_size == st.st_size
    assert safe_read(catalog.root, p, previous)[0] != "current"
    catalog.event(p, 2)
    assert _count(catalog, "beforeedit") == 0
    _drain(catalog)
    assert _count(catalog, "secondedit") == 1
    assert catalog.db.execute("SELECT max(last) FROM chunks").fetchone()[0] == 251


def test_shared_vector_survives_until_last_reference(catalog: Catalog) -> None:
    paths = ["project/left.md", "project/right.md"]
    for p in paths:
        (catalog.root / p).write_text("sharedphrase")
    _scan(catalog, 1)
    keys, texts = catalog.jobs(oldest=True)
    assert len(keys) == 1 and texts == ["sharedphrase"]
    catalog.db.execute("UPDATE vectors SET data=? WHERE key=?", (bytes(768), keys[0]))
    for i, p in enumerate(paths):
        (catalog.root / p).unlink()
        catalog.event(p, 2 + i)
        assert _count(catalog, "sharedphrase") == 1 - i
        assert catalog.db.execute("SELECT count(data) FROM vectors").fetchone()[0] == 1 - i
    assert catalog.jobs(oldest=False) == ([], [])


def test_semantics_stay_inside_canary(tmp_path: Path) -> None:
    state, root = tmp_path / "store", tmp_path / "workspace"
    state.mkdir()
    for project in ("first", "first-copy"):
        (root / project).mkdir(parents=True)
        (root / project / "source.py").write_text("def identical(): pass")
    writer = Catalog(state, root, root / "first")
    try:
        _scan(writer, 1)
        assert _count(writer, "identical") == 2
        rows = writer.db.execute(
            "SELECT p FROM files JOIN chunks ON file=files.id WHERE key IS NOT NULL"
        )
        assert [r[0] for r in rows] == ["first/source.py"]
    finally:
        writer.db.close()


def test_replacing_file_with_symlink_cannot_publish_target(catalog: Catalog) -> None:
    p = "project/index.py"
    source = catalog.root / p
    source.write_text("permittedcontent")
    _scan(catalog, 1)
    outside = catalog.root.parent / "unrelated.py"
    outside.write_text("offrootcontent")
    source.unlink()
    source.symlink_to(outside)
    assert catalog.jobs(oldest=False) == ([], [])
    catalog.event(p, 2)
    _drain(catalog)
    assert not _count(catalog, "permittedcontent")
    assert not _count(catalog, "offrootcontent")
    assert catalog.db.execute("SELECT state FROM files").fetchone()[0] == "boundary"


def test_parent_symlink_rejected_at_read_time(catalog: Catalog) -> None:
    parent = catalog.root / "project"
    outside = catalog.root.parent / "other"
    outside.mkdir()
    (outside / "example.txt").write_text("other material")
    parent.rmdir()
    parent.symlink_to(outside, target_is_directory=True)
    signature = content.signature((outside / "example.txt").stat())
    assert safe_read(catalog.root, "project/example.txt", signature)[1] == b""
    _scan(catalog, 1)
    assert not _count(catalog, "material")


def test_repeated_secret_event_and_deletion(catalog: Catalog) -> None:
    p = "project/innocent.txt"
    source = catalog.root / p
    source.write_text("token = 'syntheticvalue'")
    _scan(catalog, 1)
    catalog.event(p, 2)
    _drain(catalog)
    rows = catalog.db.execute("SELECT p,state FROM files").fetchall()
    assert len(rows) == 1 and rows[0]["state"] == "restricted"
    assert p not in rows[0]["p"]
    assert _count(catalog, "syntheticvalue") == 0
    assert catalog.jobs(oldest=True) == ([], [])
    source.unlink()
    catalog.event(p, 3)
    assert catalog.db.execute("SELECT count(*) FROM files").fetchone()[0] == 0


def test_secret_filename_is_opaque_without_reading(catalog: Catalog) -> None:
    source = catalog.root / "project" / ".env.local"
    source.write_text("privatecontent")
    _scan(catalog, 1)
    row = catalog.db.execute("SELECT state,p,name FROM files").fetchone()
    assert row["state"] == "restricted"
    assert source.name not in row["p"] and source.name not in row["name"]
    assert not _count(catalog, "privatecontent")


def test_ignore_add_and_remove_without_touching_source(catalog: Catalog) -> None:
    project = catalog.root / "project"
    source = project / "example.py"
    source.write_text("policychange")
    _scan(catalog, 1)
    assert _count(catalog, "policychange") == 1
    policy = project / ".gitignore"
    policy.write_text("example.py\n")
    catalog.event("project/.gitignore", 2)
    _scan(catalog, 2)
    assert not _count(catalog, "policychange")
    assert catalog.jobs(oldest=False) == ([], [])
    policy.unlink()
    catalog.event("project/.gitignore", 3)
    _scan(catalog, 3)
    assert _count(catalog, "policychange") == 1


def test_restart_recover_pending_and_reconcile_missing(tmp_path: Path) -> None:
    state, root = tmp_path / "store", tmp_path / "workspace"
    state.mkdir()
    root.mkdir()
    source = root / "first.py"
    source.write_text("restartproof")
    writer = Catalog(state, root, None)
    try:
        with writer.db:
            list(writer.walk("", 1))
        assert len(writer.pending()) == 1
        # Simulate a crash after writing postings but before transaction commit.
        writer.process(writer.pending()[0])
    finally:
        writer.db.close()
    reopened = Catalog(state, root, None)
    try:
        assert not _count(reopened, "restartproof")
        _drain(reopened)
        assert _count(reopened, "restartproof") == 1
        source.unlink()
        _scan(reopened, 2)
        assert not _count(reopened, "restartproof")
        assert reopened.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        reopened.db.close()


def test_no_readonly_creation(tmp_path: Path) -> None:
    from .catalog import connection

    with pytest.raises(sqlite3.OperationalError):
        connection(tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_split_preserves_unicode_offsets_and_long_lines() -> None:
    text = "文🚂" * 1500 + "\ndef late(): pass\nbody\n"
    covered = 0
    for a, b, line, last, span in content.split(text):
        assert 0 <= a <= covered < b <= len(text)
        assert span == text[a:b]
        assert line == text[:a].count("\n") + 1
        assert last == line + span.rstrip("\n").count("\n")
        covered = b
    assert covered == len(text)


def test_interrupted_walk_does_not_drop_unseen_files(catalog: Catalog) -> None:
    file = catalog.root / "project" / "keep.md"
    file.write_text("survival")
    _scan(catalog, 1)
    file.unlink()
    stream = catalog.walk("", 2)
    next(stream)
    stream.close()
    # Deletion by absence waits for a complete walk. A stale posting can
    # never be used for an embedding job because jobs validates the live file.
    assert _count(catalog, "survival") == 1
    assert catalog.jobs(oldest=True) == ([], [])
    _scan(catalog, 3)
    assert _count(catalog, "survival") == 0


def test_binding_refuses_replaced_workspace(tmp_path: Path) -> None:
    root = tmp_path / "original"
    root.mkdir()
    writer = Catalog(tmp_path, root, None)
    writer.db.close()
    root.rename(tmp_path / "other")
    root.mkdir()
    with pytest.raises(ValueError):
        Catalog(tmp_path, root, None)


def test_file_dispositions_keep_ineligible_content_out(catalog: Catalog) -> None:
    root = catalog.root
    (root / "build").mkdir()
    (root / "build" / "example.py").write_text("generated")
    (root / "empty.md").touch()
    (root / "too_large.md").write_bytes(b"a" * (content.LIMIT + 1))
    (root / "binary.txt").write_bytes(b"prefix\x00content")
    (root / "unsupported.txt").write_bytes(b"\xff\xfe")
    _scan(catalog, 1)
    assert dict(catalog.db.execute("SELECT p,state FROM files")) == {
        "build/example.py": "generated",
        "empty.md": "empty",
        "too_large.md": "large",
        "binary.txt": "binary",
        "unsupported.txt": "encoding",
    }
    assert catalog.db.execute("SELECT count(*) FROM chunks").fetchone()[0] == 0
    assert catalog.jobs(oldest=False) == ([], [])


def test_symbol_query_and_index_use_same_identifier_terms(catalog: Catalog) -> None:
    from .search import lexical

    (catalog.root / "project" / "sample.py").write_text("def showResults(): pass\n")
    _scan(catalog, 1)
    hits = lexical(catalog.db, "showResults", "symbol", "", chr(0x10FFFF))
    assert len(hits) == 1
    assert (
        catalog.db.execute("SELECT symbols FROM chunks WHERE id=?", (hits[0],)).fetchone()[0]
        == "showResults"
    )


def test_python_sentinel_keeps_credential_screening(catalog: Catalog) -> None:
    p = catalog.root / "project" / "timer.py"
    p.write_text("def reset(token: object):\n    token = object()\n    return token\n")
    _scan(catalog, 1)
    assert _count(catalog, "reset") == 1
    p.write_text(p.read_text() + "token = 'syntheticvalue'\n")
    _scan(catalog, 2)
    assert _count(catalog, "reset") == 0
    assert _count(catalog, "syntheticvalue") == 0


def test_pending_batch_does_not_sort_backlog(catalog: Catalog) -> None:
    db = catalog.db
    db.executemany(
        "INSERT INTO files(p,state,due,touched) VALUES(?,'pending',0,?)",
        [(str(i), i) for i in reversed(range(5000))],
    )
    db.execute("INSERT INTO files(p,state,due,touched) VALUES('urgent','pending',-1,1)")
    db.execute("INSERT INTO files(p,state,due,touched) VALUES('retry','failed',0,-1)")
    db.execute("INSERT INTO files(p,state,due,touched) VALUES('future','failed',1e20,-2)")
    # Bound SQLite work independently of wall time. A scan and sort of the
    # backlog consumes tens of thousands of VM instructions for this fixture.
    db.set_progress_handler(lambda: 1, 5000)
    try:
        assert [r["p"] for r in catalog.pending(4)] == ["urgent", "retry", "0", "1"]
    finally:
        db.set_progress_handler(None, 0)


@pytest.mark.parametrize("oldest", [True, False])
def test_vector_batch_respects_retries_and_avoids_sorting_queue(
    catalog: Catalog, oldest: bool
) -> None:
    db = catalog.db
    for i in range(6):
        (catalog.root / "project" / f"{i}.md").write_text(f"phrase{i}")
    _scan(catalog, 1)
    for i in range(6):
        db.execute(
            """UPDATE vectors SET queued=?,priority=? WHERE key IN
            (SELECT key FROM chunks JOIN files ON files.id=chunks.file WHERE p=?)""",
            (i, int(i == 5), f"project/{i}.md"),
        )
    db.executemany(
        "INSERT INTO vectors(key,queued,priority) VALUES(?,?,0)",
        [(i.to_bytes(4), i) for i in range(10, 5010)],
    )
    db.set_progress_handler(lambda: 1, 5000)
    try:
        assert catalog.jobs(oldest)[1] == [
            f"phrase{i}" for i in ([0, 1, 2, 3] if oldest else [5, 0, 1, 2])
        ]
    finally:
        db.set_progress_handler(None, 0)
    db.execute("UPDATE vectors SET due=1e20 WHERE queued IN (0,5)")
    assert catalog.jobs(oldest)[1] == [f"phrase{i}" for i in (1, 2, 3, 4)]
