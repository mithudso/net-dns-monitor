"""Read-only, scoped hybrid retrieval. Validate candidates against live bytes."""

from __future__ import annotations

import heapq
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from . import content as c
from .catalog import connection, prefix, safe_read
from .worker import query_vector


def location(root: Path, p: str) -> str:
    return str(root / p)


def semantic(db: sqlite3.Connection, vec: bytes, low: str, high: str) -> list[int]:
    import numpy as np

    query = np.frombuffer(vec, dtype=np.int8).astype("f")
    query /= max(1.0, float(np.linalg.norm(query)))
    # The pilot uses an exact, bounded-memory reference ranker. Never materialize
    # a workspace-sized Python vector list. One occurrence per unique input.
    cursor = db.execute(
        """SELECT min(c.id),v.data FROM vectors v CROSS JOIN chunks c ON c.key=v.key
 CROSS JOIN files f ON f.id=c.file WHERE v.data IS NOT NULL AND f.p>=? AND f.p<? GROUP BY v.key""",
        (low, high),
    )
    winners = []
    while batch := cursor.fetchmany(512):
        data = (
            np.frombuffer(b"".join(row[1] for row in batch), dtype=np.int8)
            .reshape(-1, 768)
            .astype("f")
        )
        scores = (data * query).sum(axis=1) / np.maximum(1, np.linalg.norm(data, axis=1))
        winners = heapq.nlargest(
            50,
            winners
            + [
                (float(score), row[0])
                for row, score in zip(batch, scores, strict=True)
                if score >= 0.22
            ],
        )
    return [cid for _, cid in winners]


def lexical(db: sqlite3.Connection, q: str, mode: str, low: str, high: str) -> list[int]:
    parts = re.findall(r"[^\W_]+", c.words(q))[:24]
    if not parts:
        return []
    joiner = " AND " if mode in ("exact", "symbol") else " OR "
    expr = joiner.join('"' + t + '"' for t in dict.fromkeys(parts))
    if mode == "symbol":
        expr = "symbols : (" + expr + ")"
    return [
        r[0]
        for r in db.execute(
            """SELECT ft.rowid FROM ft JOIN chunks c ON c.id=ft.rowid
 JOIN files f ON f.id=c.file WHERE ft MATCH ? AND f.p>=? AND f.p<?
 ORDER BY bm25(ft,1,5) LIMIT 50""",
            (expr, low, high),
        )
    ]


def search(state: Path, query: str, mode: str = "hybrid", scope: str = "", limit: int = 10) -> dict:
    if (
        not query.strip()
        or len(query) > 512
        or not 1 <= limit <= 50
        or mode not in {"hybrid", "name", "exact", "symbol"}
    ):
        raise ValueError("invalid search")
    q = query if mode == "exact" else query.strip()
    hits = []
    flags = []
    with closing(connection(state)) as db:
        db.execute("BEGIN")
        meta = dict(db.execute("SELECT k,v FROM meta"))
        root = Path(meta["root"])
        st = root.stat()
        if meta["identity"] != f"{st.st_dev}:{st.st_ino}" or root.resolve() != root:
            raise ValueError("workspace identity changed")
        sub = Path(scope).resolve(strict=True).relative_to(root).as_posix() if scope else ""
        low, high = prefix("" if sub == "." else sub)
        if meta.get("scanning") == "1" or meta.get("incomplete") == "1":
            flags.append("inventory incomplete")
        if meta.get("blocked"):
            flags.append(meta["blocked"])
        if mode == "name":
            term = q.casefold()
            for p, sig in db.execute(
                """SELECT p,sig FROM files WHERE name>=? AND name<? AND p>=? AND p<?
    AND state NOT IN ('restricted','boundary') ORDER BY name LIMIT ?""",
                (term, term + chr(0x10FFFF), low, high, limit * 5),
            ):
                try:
                    if c.hidden(p) or c.signature(c.inspect_path(root, p)) != sig:
                        continue
                except OSError:
                    continue
                hits.append(
                    dict(
                        path=location(root, p), line=1, end=1, mode="name", excerpt="", revision=""
                    )
                )
                if len(hits) >= limit:
                    break
            flags.append("filename prefix")
        else:
            lexical_ids = lexical(db, q, mode, low, high)
            dense = []
            if (
                mode == "hybrid"
                and meta.get("canary")
                and sub not in ("", ".")
                and not (
                    (sub + "/").startswith(meta["canary"] + "/")
                    or (meta["canary"] + "/").startswith(sub + "/")
                )
            ):
                flags.append("lexical only outside pilot")
            elif mode == "hybrid":
                vec = query_vector(state, q)
                if vec:
                    dense = semantic(db, vec, low, high)
                else:
                    flags.append("lexical only, encoder paused or unavailable")
                if meta.get("canary"):
                    flags.append("semantic pilot in " + meta["canary"])
            scores = {}
            for ranking in [lexical_ids, dense]:
                for rank, cid in enumerate(ranking, 1):
                    scores[cid] = scores.get(cid, 0) + 1 / (60 + rank)
            seen = set()
            for cid in sorted(scores, key=scores.get, reverse=True):
                row = db.execute(
                    "SELECT f.p,f.sig,f.revision,c.* FROM chunks c JOIN files f ON f.id=c.file WHERE c.id=? AND f.p>=? AND f.p<?",
                    (cid, low, high),
                ).fetchone()
                if not row or row["p"] in seen:
                    continue
                if mode == "symbol" and q.casefold() not in row["symbols"].casefold():
                    continue
                kind, data = safe_read(root, row["p"], row["sig"])
                if kind != "current" or c.digest(data) != row["revision"]:
                    continue
                text = data.decode()[row["a"] : row["b"]]
                at = text.find(q)
                if mode == "exact" and at < 0:
                    continue
                method = mode
                if mode == "hybrid":
                    method = (
                        "hybrid"
                        if cid in dense and cid in lexical_ids
                        else "semantic"
                        if cid in dense
                        else "lexical"
                    )
                line = row["line"]
                if at >= 0:
                    line += text[:at].count("\n")
                    text = text[max(text.rfind("\n", 0, at) + 1, at - 80) :]
                hits.append(
                    dict(
                        path=location(root, row["p"]),
                        line=line,
                        end=row["last"],
                        excerpt=text[:640],
                        mode=method,
                        revision=row["revision"],
                        score=round(scores[cid], 6),
                    )
                )
                seen.add(row["p"])
                if len(hits) >= limit:
                    break
            if mode == "exact":
                # Punctuation, infixes and boundary-spanning literals may have
                # no matching FTS token. A bounded live scan closes small scopes.
                deadline = time.monotonic() + (0.04 if hits else 0.25)
                total = 0
                if len(hits) < limit:
                    # Prefer a streaming path range. A state lookup sorts all
                    # matching files before we can even check the deadline.
                    for row in db.execute(
                        """SELECT p,sig,revision FROM files
                        WHERE p>=? AND p<? AND likely(state='current') ORDER BY p""",
                        (low, high),
                    ):
                        if time.monotonic() >= deadline or total >= 8 * 1024 * 1024:
                            flags.append("literal scan incomplete, narrow scope")
                            break
                        if row["p"] in seen:
                            continue
                        kind, data = safe_read(root, row["p"], row["sig"])
                        total += len(data)
                        if kind != "current" or c.digest(data) != row["revision"]:
                            continue
                        text = data.decode()
                        at = text.find(q)
                        if at < 0:
                            continue
                        line = text.count("\n", 0, at) + 1
                        hits.append(
                            dict(
                                path=location(root, row["p"]),
                                line=line,
                                end=line + q.count("\n"),
                                excerpt=text[
                                    max(text.rfind("\n", 0, at) + 1, at - 80) : at + len(q) + 40
                                ],
                                mode="exact",
                                revision=row["revision"],
                            )
                        )
                        if len(hits) >= limit:
                            break
        return dict(
            hits=hits,
            status=" · ".join([scope or str(root), "coverage may be partial", *flags]),
            catalog=meta["catalog"],
        )
