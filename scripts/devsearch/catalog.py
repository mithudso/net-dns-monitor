"""One recoverable writer. Readers only see committed file generations."""

from __future__ import annotations

import os
import sqlite3
import stat
import time
import uuid
from collections import OrderedDict
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path

from . import content as c
from .encoder import MODEL_ID

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v TEXT);
CREATE TABLE IF NOT EXISTS files(
 id INTEGER PRIMARY KEY, p TEXT UNIQUE, name TEXT, sig TEXT, seen INTEGER, state TEXT,
 revision TEXT DEFAULT '', touched REAL, due REAL DEFAULT 0, attempts INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS names ON files(name);
CREATE INDEX IF NOT EXISTS backlog ON files(due,touched) WHERE state IN ('pending','failed');
CREATE INDEX IF NOT EXISTS states ON files(state);
CREATE TABLE IF NOT EXISTS chunks(
 id INTEGER PRIMARY KEY AUTOINCREMENT, file INTEGER REFERENCES files ON DELETE CASCADE, a INTEGER,b INTEGER,
 line INTEGER, last INTEGER, key BLOB, symbols TEXT);
CREATE INDEX IF NOT EXISTS byfile ON chunks(file);
CREATE INDEX IF NOT EXISTS bykey ON chunks(key) WHERE key IS NOT NULL;
CREATE VIRTUAL TABLE IF NOT EXISTS ft USING fts5(body,symbols,content='',contentless_delete=1);
CREATE TABLE IF NOT EXISTS vectors(
 key BLOB PRIMARY KEY, data BLOB, due REAL DEFAULT 0, attempts INTEGER DEFAULT 0,
 queued REAL, priority INTEGER);
CREATE INDEX IF NOT EXISTS age ON vectors(queued) WHERE data IS NULL;
CREATE INDEX IF NOT EXISTS priority ON vectors(priority DESC,queued) WHERE data IS NULL;
CREATE INDEX IF NOT EXISTS jobs ON vectors(due,queued) WHERE data IS NULL;
CREATE TRIGGER IF NOT EXISTS dropchunk AFTER DELETE ON chunks BEGIN
 DELETE FROM ft WHERE rowid=old.id;
 DELETE FROM vectors WHERE key=old.key AND NOT EXISTS(SELECT 1 FROM chunks WHERE key=old.key);
END;
CREATE TABLE IF NOT EXISTS dirty(p TEXT PRIMARY KEY, due REAL, first REAL);
CREATE TABLE IF NOT EXISTS gaps(p TEXT PRIMARY KEY, reason TEXT);
"""


def put(db: sqlite3.Connection, **values: object) -> None:
    db.executemany(
        "INSERT OR REPLACE INTO meta VALUES(?,?)", [(k, str(v)) for k, v in values.items()]
    )


def connection(state: Path, write: bool = False) -> sqlite3.Connection:
    db = sqlite3.connect(
        (state / "catalog.sqlite").as_uri() + ("?mode=rwc" if write else "?mode=ro"),
        uri=True,
        timeout=3,
    )
    db.row_factory = sqlite3.Row
    db.execute("pragma cache_size=-16384")
    db.execute("pragma foreign_keys=ON")
    if write:
        db.execute("pragma journal_mode=WAL")
        db.execute("pragma secure_delete=FAST")
        db.executescript(SCHEMA)
    return db


@lru_cache(maxsize=4096)
def ignore_rules(root: Path, parent: str, sig: str):
    from pathspec import GitIgnoreSpec

    with c.directory(root, parent) as fd:
        f = os.open(".gitignore", os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(f, "rb") as src:
            st = os.fstat(f)
            if not stat.S_ISREG(st.st_mode) or st.st_size > 131072 or c.signature(st) != sig:
                raise PermissionError
            return GitIgnoreSpec.from_lines(src.read(131073).decode().splitlines())


def ignored(root: Path, p: str) -> bool:
    parent = ""
    rest = p
    while True:
        try:
            st = c.inspect_path(root, parent + ".gitignore")
        except FileNotFoundError:
            pass
        else:
            if ignore_rules(root, parent.rstrip("/"), c.signature(st)).match_file(rest):
                return True
        part, sep, rest = rest.partition("/")
        if not sep:
            return False
        parent += part + "/"


def safe_read(root: Path, p: str, sig: str) -> tuple[str, bytes]:
    try:
        if ignored(root, p):
            return "ignored", b""
        return c.read(root, p, sig)
    except (OSError, ValueError, ArithmeticError, RecursionError, IndexError):
        return "failed", b""


def opaque(p: str) -> str:
    return "@restricted/" + c.digest(os.fsencode(p))


def prefix(p: str) -> tuple[str, str]:
    return (p + "/", p + "0") if p else ("", chr(0x10FFFF))


class Catalog:
    def __init__(self, state: Path, root: Path, canary: Path | None) -> None:
        self.root = root
        self.recent = OrderedDict()
        self.dev = root.stat().st_dev
        self.inode = root.stat().st_ino
        self.db = db = connection(state, True)
        self.scope = canary.relative_to(root).as_posix() if canary and canary != root else ""
        meta = dict(db.execute("SELECT k,v FROM meta"))
        identity = f"{self.dev}:{root.stat().st_ino}"
        if meta and (
            meta["root"] != str(root)
            or meta["identity"] != identity
            or meta["model"] != MODEL_ID
            or (self.scope and meta["canary"] != self.scope)
        ):
            db.close()
            raise ValueError("catalog root, scope or model changed; use a new state directory")
        with db:
            put(
                db,
                root=root,
                identity=identity,
                canary=self.scope,
                model=MODEL_ID,
                catalog=meta.get("catalog", uuid.uuid4().hex),
                pid=os.getpid(),
                started=time.time(),
                scanning=1,
            )

    def observe(self, p: str, st: os.stat_result, epoch: int, urgent: bool = False) -> None:
        db = self.db
        kind = c.disposition(p, st, self.dev)
        if kind == "restricted":
            p = opaque(p)
        sig = c.signature(st)
        row = db.execute("SELECT id,sig,state,touched FROM files WHERE p=?", (p,)).fetchone()
        now = time.time()
        if kind == "pending" and row is None:
            masked = db.execute("SELECT id,sig FROM files WHERE p=?", (opaque(p),)).fetchone()
            if masked:
                if masked["sig"] == "screen2:" + sig:
                    db.execute("UPDATE files SET seen=? WHERE id=?", (epoch, masked["id"]))
                    return
                db.execute("DELETE FROM files WHERE id=?", (masked["id"],))
        if row and row["state"] in {"current", "ignored"} and not urgent:
            try:
                urgent = ignored(self.root, p) != (row["state"] == "ignored")
            except (OSError, ValueError, ArithmeticError, RecursionError, IndexError):
                urgent = True
        if (
            row
            and not self.scope
            and row["state"] == "current"
            and db.execute(
                "SELECT 1 FROM chunks WHERE file=? AND key IS NULL LIMIT 1", (row["id"],)
            ).fetchone()
        ):
            # Expansion is explicit. Only previously lexical-only files need new jobs.
            urgent = True
        if (
            row
            and sig == row["sig"]
            and not urgent
            and (kind != "pending" or now - row["touched"] < 604800)
        ):
            db.execute("UPDATE files SET seen=? WHERE id=?", (epoch, row["id"]))
            return
        if row:
            # Preserve only bounded vectors, never content. Queries cannot access this cache.
            for key, data in db.execute(
                "SELECT c.key,v.data FROM chunks c JOIN vectors v ON v.key=c.key WHERE c.file=? AND v.data IS NOT NULL",
                (row["id"],),
            ):
                self.recent[key] = data
                if len(self.recent) > 2048:
                    self.recent.popitem(last=False)
            db.execute("DELETE FROM files WHERE id=?", (row["id"],))
        db.execute(
            "INSERT INTO files(p,name,sig,seen,state,touched,due) VALUES(?,?,?,?,?,?,?)",
            (p, p.rpartition("/")[2].casefold(), sig, epoch, kind, now, -1 if urgent else 0),
        )

    def walk(self, sub: str, epoch: int) -> Iterator[None]:
        """Mark/sweep only after a complete walk. Restart safely after any interruption."""
        todo = [sub]
        n = 0
        failed = False
        while todo:
            parent = todo.pop()
            try:
                with c.directory(self.root, parent) as fd, os.scandir(fd) as entries:
                    for e in entries:
                        p = parent + "/" + e.name if parent else e.name
                        st = e.stat(follow_symlinks=False)
                        if stat.S_ISDIR(st.st_mode) and st.st_dev == self.dev:
                            if c.hidden(p):
                                self.db.execute(
                                    "INSERT OR REPLACE INTO gaps VALUES(?,'restricted subtree')",
                                    (opaque(p),),
                                )
                            else:
                                todo.append(p)
                        else:
                            self.observe(p, st, epoch)
                        n += 1
                        if n % 256 == 0:
                            yield
            except (OSError, ValueError) as err:
                failed = True
                self.db.execute(
                    "INSERT OR REPLACE INTO gaps VALUES(?,?)", (opaque(parent), type(err).__name__)
                )
            if len(todo) % 64 == 0 or n == 0:
                yield
        if not failed:
            low, high = prefix(sub)
            while self.db.execute(
                "DELETE FROM files WHERE id IN (SELECT id FROM files WHERE p>=? AND p<? AND seen<? LIMIT 256)",
                (low, high, epoch),
            ).rowcount:
                yield
        if not sub:
            put(self.db, last_walk=time.time(), incomplete=int(failed), scanning=0)
        yield

    def event(self, p: str, epoch: int) -> bool:
        """A directory event requires a fresh traversal. File changes revoke old postings now."""
        db = self.db
        if not p or p.endswith(".gitignore"):
            return True
        try:
            st = c.inspect_path(self.root, p)
        except (FileNotFoundError, NotADirectoryError):
            db.execute(
                "DELETE FROM files WHERE p IN (?,?) OR (p>=? AND p<?)", (p, opaque(p), *prefix(p))
            )
            return False
        except OSError:
            return True
        if stat.S_ISDIR(st.st_mode):
            return True
        self.observe(p, st, epoch, True)
        return False

    def process(self, row: sqlite3.Row) -> int:
        db = self.db
        p = row["p"]
        kind, data = safe_read(self.root, p, row["sig"])
        if kind in ("changed", "failed"):
            attempt = row["attempts"] + 1
            db.execute(
                "UPDATE files SET state='failed',due=?,attempts=? WHERE id=?",
                (time.time() + (5, 30, 120, 600, 3600)[min(4, attempt - 1)], attempt, row["id"]),
            )
            if kind == "changed":
                self.event(p, time.time_ns())
            return 0
        semantic = not self.scope or p.startswith(self.scope + "/")
        now = time.time()
        if data:
            for a, b, line, last, text in c.split(data.decode()):
                if not text.strip():
                    continue
                symbols = " ".join((m[1] or m[2]) for m in c.SYMBOL.finditer(text))
                key = None
                if semantic:
                    # Restrict reuse to one project. The catalog itself is bound to one model.
                    key = bytes.fromhex(c.digest((p.split("/")[0] + "\0" + text).encode()))
                    db.execute(
                        "INSERT OR IGNORE INTO vectors(key,queued,priority,data) VALUES(?,?,?,?)",
                        (key, now, int(row["due"] < 0), self.recent.pop(key, None)),
                    )
                cid = db.execute(
                    "INSERT INTO chunks(file,a,b,line,last,key,symbols) VALUES(?,?,?,?,?,?,?)",
                    (row["id"], a, b, line, last, key, symbols),
                ).lastrowid
                db.execute(
                    "INSERT INTO ft(rowid,body,symbols) VALUES(?,?,?)",
                    (cid, c.words(text), c.words(symbols)),
                )
        if kind == "restricted":
            db.execute(
                "UPDATE files SET p=?,name='',sig='screen2:'||sig WHERE id=?",
                (opaque(p), row["id"]),
            )
        db.execute(
            "UPDATE files SET state=?,revision=?,touched=? WHERE id=?",
            (kind, c.digest(data) if data else "", now, row["id"]),
        )
        return len(data)

    def pending(self, limit: int = 16) -> list[sqlite3.Row]:
        # The state index would sort the entire backlog for every small batch.
        # The partial index already excludes finished files and orders by due.
        return self.db.execute(
            """SELECT * FROM files INDEXED BY backlog
            WHERE state IN ('pending','failed') AND due<=? ORDER BY due,touched LIMIT ?""",
            (time.time(), limit),
        ).fetchall()

    def jobs(self, oldest: bool) -> tuple[list[bytes], list[str]]:
        order = "queued" if oldest else "priority DESC,queued"
        db = self.db
        now = time.time()
        # Read the head directly from the age or priority index. Filtering by
        # due first makes SQLite sort the entire ready queue for each batch.
        rows = db.execute(
            f"SELECT key, due<=? AS ready FROM vectors WHERE data IS NULL ORDER BY {order} LIMIT 4",
            (now,),
        ).fetchall()
        if not all(row["ready"] for row in rows):
            # A deferred retry must not block later jobs. The due index also
            # avoids walking a large queue when every retry is in the future.
            rows = db.execute(
                f"SELECT key FROM vectors WHERE data IS NULL AND due<=? ORDER BY {order} LIMIT 4",
                (now,),
            ).fetchall()
        keys = []
        texts = []
        cached = {}
        for job in rows:
            key = job["key"]
            row = db.execute(
                "SELECT f.p,f.sig,f.revision,c.a,c.b FROM chunks c JOIN files f ON c.file=f.id WHERE c.key=? LIMIT 1",
                (key,),
            ).fetchone()
            if not row:
                continue
            p = row["p"]
            if p not in cached:
                kind, data = safe_read(self.root, p, row["sig"])
                if kind != "current" or c.digest(data) != row["revision"]:
                    self.event(p, time.time_ns())
                    continue
                cached[p] = data.decode()
            keys.append(key)
            texts.append(cached[p][row["a"] : row["b"]])
        return keys, texts
