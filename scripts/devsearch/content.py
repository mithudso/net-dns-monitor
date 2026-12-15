"""Read workspace data through a pinned directory, never via a project import."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

LIMIT = 1024 * 1024
PRIVATE = re.compile(
    r"(?i)(^|[._-])(credentials?|secrets?|tokens?|passwords?|keychain|private|cookies?|auth|sessions?|history|transcripts?|\.env|id_rsa|id_ed25519)([._-]|$)|^\.(env|aws|ssh|gnupg|remember|claude|codex|opencode|stele|npmrc|pypirc|netrc|chroma_db)([._-]|$)|\.(pem|key|pfx|p12|kdbx|jks|mobileprovision)$"
)
GENERATED = frozenset(
    [
        ".git",
        ".svn",
        ".hg",
        "node_modules",
        "vendor",
        ".venv",
        "venv",
        "env",
        ".tox",
        ".cache",
        ".next",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        "__pycache__",
        "target",
        "build",
        "dist",
        "deriveddata",
        "pods",
        "site-packages",
        ".semantic-index-locks",
        ".idea",
        ".gradle",
        ".terraform",
    ]
)
TEXT = frozenset(
    [
        "md",
        "markdown",
        "txt",
        "rst",
        "toml",
        "py",
        "pyi",
        "rb",
        "go",
        "java",
        "rs",
        "c",
        "cpp",
        "cc",
        "h",
        "hpp",
        "m",
        "mm",
        "cs",
        "ts",
        "tsx",
        "js",
        "jsx",
        "mjs",
        "cjs",
        "css",
        "scss",
        "html",
        "xml",
        "vue",
        "svelte",
        "yaml",
        "yml",
        "json",
        "jsonl",
        "sql",
        "php",
        "kotlin",
        "kt",
        "swift",
        "sh",
        "bash",
        "zsh",
        "fish",
        "lua",
        "scala",
        "tf",
        "ini",
        "cfg",
        "conf",
        "csv",
        "tsv",
        "proto",
        "graphql",
        "dart",
        "r",
        "jl",
        "ps1",
        "pl",
        "tex",
        "org",
        "adoc",
        "ipynb",
    ]
)
SENSITIVE = re.compile(
    rb"(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\b(?:gh[pousr]_|github_pat_|sk-|xox[baprs]-|AKIA)[\w-]{12,}|\bBearer\s+[\w.=-]{12,}|://[^\s/]+:[^\s/]+@|(?:password|passwd|api[_-]?key|access[_-]?key|secret|token|authorization)[\"']?\s*[:=]\s*[\"']?[^\s\"'{}$]{6,}"
)
SYMBOL = re.compile(
    r"(?m)^[ \t]*(?:(?:export|public|private|async|static|pub|default|final|open)\s+)*(?:def|class|struct|enum|protocol|func|function|fn|interface|type|const|let|var|trait|impl)\s+([\w$]+)|^#{1,6} +(.{1,120})"
)
DIR = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY


def hidden(rel: str) -> bool:
    return any(
        PRIVATE.search(p) or any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in p)
        for p in rel.split("/")
    )


def disposition(rel: str, st: os.stat_result, device: int) -> str:
    if hidden(rel):
        return "restricted"
    if st.st_dev != device or not stat.S_ISREG(st.st_mode):
        return "boundary"
    parts = rel.lower().split("/")
    if any(p in GENERATED for p in parts[:-1]):
        return "generated"
    if not st.st_size:
        return "empty"
    if st.st_size > LIMIT:
        return "large"
    if "." in parts[-1] and parts[-1].rsplit(".", 1)[1] not in TEXT:
        return "other"
    return "pending"


def signature(st: os.stat_result) -> str:
    return f"{st.st_dev}:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}:{st.st_ctime_ns}"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@contextmanager
def directory(root: Path, rel: str) -> Iterator[int]:
    fd = os.open(root, DIR)
    try:
        device = os.fstat(fd).st_dev
        for p in rel.split("/") if rel else ():
            if p in ("", ".", ".."):
                raise ValueError("invalid component")
            new = os.open(p, DIR, dir_fd=fd)
            os.close(fd)
            fd = new
            if os.fstat(fd).st_dev != device:
                raise PermissionError("mount boundary")
        yield fd
    finally:
        os.close(fd)


def inspect_path(root: Path, rel: str) -> os.stat_result:
    parent, _, name = rel.rpartition("/")
    with directory(root, parent) as fd:
        return os.stat(name, dir_fd=fd, follow_symlinks=False)


def read(root: Path, rel: str, sig: str) -> tuple[str, bytes]:
    """Screen again on every read. A changed or unavailable file cannot validate a hit."""
    parent, _, name = rel.rpartition("/")
    if hidden(rel) or name in ("", ".", ".."):
        return "restricted", b""
    with directory(root, parent) as fd:
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if disposition(rel, st, os.fstat(fd).st_dev) != "pending" or signature(st) != sig:
            return "changed", b""
        f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(f, "rb") as src:
            if signature(os.fstat(f)) != sig:
                return "changed", b""
            data = src.read(LIMIT + 1)
            if signature(os.fstat(f)) != sig or len(data) != st.st_size:
                return "changed", b""
    # A Python identity sentinel and an object type annotation carry no
    # credential. Keep screening the rest of the file, including quoted values.
    screened = data
    if rel.endswith(".py"):
        screened = re.sub(
            rb"\btoken[ \t]*(?:=[ \t]*object\(\)(?=[ \t]*(?:#|$))|:[ \t]*object(?=\)))",
            b"",
            data,
            flags=re.M,
        )
    if SENSITIVE.search(screened):
        return "restricted", b""
    if b"\x00" in data:
        return "binary", b""
    try:
        data.decode("utf8")
    except UnicodeError:
        return "encoding", b""
    return "current", data


def split(text: str) -> Iterator[tuple[int, int, int, int, str]]:
    """Keep line anchors even across splits inside a single minified line."""
    start = 0
    line = 1
    while start < len(text):
        end = min(start + 1200, len(text))
        if end < len(text):
            boundaries = list(SYMBOL.finditer(text, start + 640, end))
            nl = text.rfind("\n", start + 640, end)
            if boundaries:
                end = boundaries[-1].start()
            elif nl >= 0:
                end = nl + 1
        chunk = text[start:end]
        yield start, end, line, line + chunk.rstrip("\n").count("\n"), chunk
        pos = end
        if end < len(text) and text[end - 1] != "\n":
            pos -= 96
        line += text.count("\n", start, pos)
        start = pos


def words(text: str) -> str:
    return re.sub(r"(?<=[a-z])(?=[A-Z])", " ", text.replace("_", "-"))
