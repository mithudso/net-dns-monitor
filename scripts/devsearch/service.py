"""Durable queues, native event delivery and one local embedding worker."""

from __future__ import annotations

import fcntl
import hashlib
import os
import queue
import signal
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

from .catalog import Catalog, connection, put
from .content import hidden
from .events import watch
from .governor import TARGET_RSS, Governor
from .search import search as search
from .worker import Worker, answer


def version() -> str:
    h = hashlib.sha256()
    for path in sorted(Path(__file__).parent.glob("*.py")):
        if not path.name.startswith("test_"):
            h.update(path.name.encode())
            h.update(path.read_bytes())
    return h.hexdigest()


def pause(state: Path, paused: bool) -> None:
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if paused:
        (state / "paused").touch(mode=0o600)
    else:
        (state / "paused").unlink(missing_ok=True)


def status(state: Path) -> dict:
    with closing(connection(state)) as db:
        db.execute("BEGIN")
        out = dict(db.execute("SELECT k,v FROM meta"))
        out["files"] = dict(db.execute("SELECT state,count(*) FROM files GROUP BY state"))
        out["directories_skipped"] = dict(
            db.execute("SELECT reason,count(*) FROM gaps GROUP BY reason")
        )
        out["dirty"] = db.execute("SELECT count(*) FROM dirty").fetchone()[0]
        out["vectors"], out["vector_queue"], out["vector_retries"], oldest = db.execute(
            "SELECT count(data),count(*)-count(data),coalesce(sum(attempts>0),0),min(CASE WHEN data IS NULL THEN queued END) FROM vectors"
        ).fetchone()
        out["oldest_vector_seconds"] = round(time.time() - oldest, 1) if oldest else 0
        out["semantic_files"] = db.execute(
            "SELECT count(*) FROM (SELECT c.file FROM chunks c JOIN vectors v ON v.key=c.key GROUP BY c.file HAVING count(*)=count(v.data))"
        ).fetchone()[0]
        out["pending_lexical_seconds"] = int(
            max(
                0,
                time.time()
                - (
                    db.execute(
                        "SELECT min(touched) FROM files WHERE state IN ('pending','failed')"
                    ).fetchone()[0]
                    or time.time()
                ),
            )
        )
        out["paused"] = (state / "paused").exists()
        out["heartbeat_age_seconds"] = round(time.time() - float(out.get("heartbeat", 0)), 1)
        out["online"] = out["heartbeat_age_seconds"] < 30 and (state / "query.sock").is_socket()
        out["reader_version"] = version()
        return out


class Scheduler:
    def __init__(self, cat: Catalog, state: Path) -> None:
        self.cat = cat
        self.db = cat.db
        self.state = state
        self.changes = queue.Queue(maxsize=4096)
        self.overflow = threading.Event()
        self.worker = Worker(state)
        self.guard = Governor(state)
        self.guard.split_budget()
        self.batch = None
        self.executor = None
        self.key_batch = []

        self.round = 0
        self.last_beat = 0.0
        self.next_walk = 0.0
        self.walker = None
        self.rescan = False
        self.priority = []
        if cat.scope:
            self.priority.append(cat.scope)

    def notify(self, path: str) -> None:
        try:
            self.changes.put_nowait(path)
        except queue.Full:
            self.overflow.set()

    def schedule(self, p: str) -> None:
        if not p or len(self.priority) >= 32:
            self.rescan = True
        elif p not in self.priority and not hidden(p):
            self.priority.append(p)

    def collect(self, now: float) -> None:
        if self.overflow.is_set():
            self.overflow.clear()
            self.rescan = True
        for _ in range(256):
            try:
                p = Path(self.changes.get_nowait()).relative_to(self.cat.root).as_posix()
            except queue.Empty:
                break
            except ValueError:
                self.rescan = True
                continue
            if p == "." or ".." in Path(p).parts:
                self.rescan = True
                continue
            if hidden(p):
                continue
            self.db.execute(
                """INSERT INTO dirty VALUES(?,?,?) ON CONFLICT(p)
   DO UPDATE SET due=min(dirty.first+3,excluded.due)""",
                (p, now + 0.5, now),
            )
        if self.db.execute("SELECT count(*) FROM dirty").fetchone()[0] > 8192:
            self.db.execute("DELETE FROM dirty")
            self.rescan = True

    def reconcile(self, now: float) -> None:
        for (p,) in self.db.execute(
            "SELECT p FROM dirty WHERE due<=? ORDER BY due LIMIT 32", (now,)
        ).fetchall():
            self.db.execute("DELETE FROM dirty WHERE p=?", (p,))
            if self.cat.event(p, time.time_ns()):
                self.schedule(p.rpartition("/")[0] if p.endswith(".gitignore") else p)
        if self.walker is None:
            if self.priority:
                sub = self.priority.pop(0)
            elif self.rescan or now >= self.next_walk:
                sub = ""
                self.rescan = False
                self.next_walk = now + 86400
                self.db.execute("DELETE FROM gaps")
                put(self.db, scanning=1)
            else:
                return
            self.walker = self.cat.walk(sub, time.time_ns())
        if next(self.walker, False) is False:
            self.walker = None

    def embed(self) -> None:
        if self.worker.retry > time.monotonic():
            return
        with self.db:
            keys, texts = self.cat.jobs(self.round % 5 == 0)
        if not texts:
            return
        if self.executor is not None:
            self.key_batch = keys
            self.batch = self.executor.submit(self.worker.encode, texts)
            return
        self.finish(keys, self.worker.encode(texts))

    def finish(self, keys: list[bytes], vectors: list[bytes]) -> None:
        # Immutable keys include the exact input and project. Removed keys
        # cannot be re-created by late completion of a superseded batch.
        with self.db:
            if vectors:
                self.db.executemany(
                    "UPDATE vectors SET data=?,attempts=0 WHERE key=? AND data IS NULL",
                    zip(vectors, keys, strict=True),
                )
            else:
                self.db.executemany(
                    """UPDATE vectors SET due=?+CASE attempts
    WHEN 0 THEN 5 WHEN 1 THEN 30 WHEN 2 THEN 120 WHEN 3 THEN 600 ELSE 3600 END,
    attempts=attempts+1 WHERE key=?""",
                    [(time.time(), k) for k in keys],
                )

    def tick(self, server: socket.socket) -> None:
        identity = self.cat.root.stat()
        if (identity.st_dev, identity.st_ino) != (self.cat.dev, self.cat.inode):
            raise RuntimeError("workspace root replaced")
        now = time.time()
        reason = self.guard.check()
        if self.batch is not None and self.batch.done():
            self.finish(self.key_batch, self.batch.result())
            self.batch = None
        if self.batch is None and (reason or self.guard.rss > TARGET_RSS):
            self.worker.close()
        served = self.batch is None and answer(
            server, self.worker, not reason and self.guard.rss <= TARGET_RSS
        )
        with self.db:
            self.collect(now)
            if now - self.last_beat >= 2:
                self.last_beat = now
                put(
                    self.db,
                    heartbeat=now,
                    blocked=reason,
                    rss_bytes=self.guard.rss,
                    encoder_error=self.worker.error,
                )
            if reason:
                return
            self.reconcile(now)
            rows = self.cat.pending()
        read_bytes = 0
        with self.db:
            for row in rows:
                read_bytes += self.cat.process(row)
                if read_bytes >= 2**20 or time.time() - now > 0.12:
                    break
        if self.batch is None and not served and self.guard.can_embed() and not self.guard.check():
            self.embed()
        self.round += 1
        self.guard.throttle(read_bytes)


def run(state: Path, root: Path, canary: Path | None = None) -> None:
    os.umask(0o077)
    state = state.resolve()
    root = root.resolve(strict=True)
    if root == root.parent or state.is_relative_to(root):
        raise ValueError("invalid state or root")
    state.mkdir(parents=True, mode=0o700, exist_ok=True)
    if state.stat().st_uid != os.getuid():
        raise PermissionError
    state.chmod(0o700)
    path = state / "query.sock"
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    with (
        (state / "writer.lock").open("a") as lock,
        socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server,
    ):
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        path.unlink(missing_ok=True)
        server.bind(str(path))
        server.listen(8)
        server.setblocking(False)
        cat = Catalog(state, root, canary)
        schedule = Scheduler(cat, state)
        with cat.db:
            put(cat.db, version=version())
        unwatch = watch(root, schedule.notify)
        schedule.executor = ThreadPoolExecutor(max_workers=1)
        try:
            while not stop.is_set():
                schedule.tick(server)
                if schedule.walker is None or schedule.guard.check():
                    stop.wait(0.1)
        finally:
            unwatch()
            schedule.executor.shutdown(wait=True, cancel_futures=True)
            schedule.worker.close()
            cat.db.close()
            path.unlink(missing_ok=True)
