"""End-to-end writer, client and worker lifecycle tests with no model or live watcher."""

import sqlite3
import time
from pathlib import Path

import pytest

from .catalog import Catalog
from .search import search
from .service import Scheduler, pause, status
from .worker import query_vector


def drain(cat: Catalog) -> None:
    with cat.db:
        list(cat.walk("", time.time_ns()))
        while rows := cat.pending():
            for row in rows:
                cat.process(row)


@pytest.fixture
def workspace(tmp_path: Path):
    base = tmp_path.resolve()
    root = base / "dev"
    state = base / "index"
    state.mkdir()
    for name in ("project", "sibling"):
        (root / name).mkdir(parents=True)
        (root / name / "example.py").write_text("def testFunction():\n    return 'late word'\n")
    cat = Catalog(state, root, root / "project")
    drain(cat)
    try:
        yield cat, state
    finally:
        cat.db.close()


@pytest.mark.parametrize(
    ("mode", "query"),
    [
        ("name", "exam"),
        ("exact", "rn 'lat"),
        ("exact", "():"),
        ("symbol", "testFunction"),
        ("hybrid", "testFunction"),
    ],
)
def test_reader_scope_and_revocation(workspace, mode, query):
    cat, state = workspace
    scope = cat.root / "project"
    (hit,) = search(state, query, mode, str(scope))["hits"]
    assert hit["path"] == str(scope / "example.py")
    (scope / "example.py").write_text("edit")
    assert not search(state, query, mode, str(scope))["hits"]
    with pytest.raises(ValueError):
        search(state, query, mode, str(state))


def test_manual_pause_is_durable(workspace):
    cat, state = workspace
    pause(state, True)
    assert status(state)["paused"]
    assert not query_vector(state, "testFunction")
    assert len(search(state, "testFunction")["hits"]) == 2
    pause(state, False)
    assert not status(state)["paused"]
    assert status(state)["reader_version"]


def test_dirty_journal_survives_restart(workspace):
    cat, state = workspace
    p = cat.root / "project" / "example.py"
    p.unlink()
    scheduler = Scheduler(cat, state)
    for _ in range(10):
        scheduler.notify(str(p))
    with cat.db:
        scheduler.collect(1.0)
    assert status(state)["dirty"] == 1
    cat.db.close()
    restored = Catalog(state, cat.root, cat.root / "project")
    with restored.db:
        Scheduler(restored, state).reconcile(2.0)
    assert status(state)["dirty"] == 0
    assert (
        restored.db.execute(
            "SELECT count(*) FROM files WHERE p=?", ("project/example.py",)
        ).fetchone()[0]
        == 0
    )
    restored.db.close()


def test_expansion_only_enqueues_missing_content(workspace):
    cat, state = workspace
    assert status(state)["vector_queue"] == 1
    cat.db.execute("UPDATE vectors SET data=?", (bytes(768),))
    cat.db.commit()
    cat.db.close()
    expanded = Catalog(state, cat.root, None)
    drain(expanded)
    counts = status(state)
    assert counts["vector_queue"] == counts["vectors"] == 1
    expanded.db.close()
    with pytest.raises(ValueError):
        Catalog(state, cat.root, cat.root / "project")


def test_corrupt_database_not_silently_replaced(tmp_path):
    path = tmp_path / "catalog.sqlite"
    path.write_bytes(b"invalid database" * 10)
    with pytest.raises(sqlite3.DatabaseError):
        status(tmp_path)
    assert path.read_bytes() == b"invalid database" * 10


def test_lexical_survives_failed_and_superseded_jobs(workspace):
    cat, state = workspace
    scheduler = Scheduler(cat, state)

    class Failed:
        retry = 0

        @staticmethod
        def encode(texts):
            return []

    scheduler.worker = Failed()
    scheduler.embed()
    assert status(state)["vector_retries"] == 1
    assert search(state, "late word", "exact")["hits"]
    cat.db.execute("UPDATE vectors SET due=0")

    class Stale:
        retry = 0

        @staticmethod
        def encode(texts):
            (cat.root / "project/example.py").unlink()
            cat.event("project/example.py", time.time_ns())
            return [bytes(768)] * len(texts)

    scheduler.worker = Stale()
    scheduler.embed()
    assert status(state)["vectors"] == 0
    assert status(state)["vector_queue"] == 0
