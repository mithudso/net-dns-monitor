"""Paginated, local PDF from exactly the reviewed text, with no external renderer."""

from __future__ import annotations

import os
import tempfile
import textwrap


# Only the already redacted, fixed-vocabulary report may be passed in.
# PDF standard fonts with WinAnsi encoding support the report's punctuation.
def _text(x, y, size, text, bold=False, color="0.09 0.17 0.26"):
    encoded = text.encode("cp1252").hex()
    font = "B" if bold else "R"
    return f"BT /{font} {size} Tf {color} rg {x} {y} Td <{encoded}> Tj ET\n"


def render(text: str) -> bytes:
    lines = []
    for line in text.splitlines():
        if line == "Network incident summary for ISP or IT":
            continue
        title = line.startswith(
            ("Last ", "Previous ", "All connection checks", "Monitoring coverage")
        )
        for chunk in textwrap.wrap(line, width=64 if title else 80) or [""]:
            lines.append((chunk, title))
    pages = [lines[i : i + 41] for i in range(0, len(lines), 41)] or [[]]
    refs = " ".join(f"{5 + 2 * i} 0 R" for i in range(len(pages)))
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        f"<< /Type /Pages /Count {len(pages)} /Kids [{refs}] >>".encode(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
    ]
    for i, page in enumerate(pages):
        objects.append(
            (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                f"/Resources << /Font << /R 3 0 R /B 4 0 R >> >> /Contents {6 + 2 * i} 0 R >>"
            ).encode()
        )
        parts = [
            "0.05 0.17 0.26 rg 0 698 612 94 re f\n",
            _text(40, 757, 10, "NET DNS MONITOR    /    CONNECTION REPORT", True, "0.51 0.90 0.85"),
            _text(40, 720, 21, "Network incident summary for ISP or IT", True, "1 1 1"),
            _text(40, 26, 9, "Local measurements   /   Review before sharing"),
            _text(515, 26, 9, f"{i + 1} / {len(pages)}"),
        ]
        for j, (line, bold) in enumerate(page):
            parts.append(_text(40, 674 - 15 * j, 10 if bold else 9, line, bold))
        body = "".join(parts).encode("ascii")
        objects.append(f"<< /Length {len(body)} >>\nstream\n".encode() + body + b"endstream")
    output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, obj in enumerate(objects, 1):
        offsets.append(len(output))
        output.extend(f"{i} 0 obj\n".encode() + obj + b"\nendobj\n")
    start = len(output)
    size = len(objects) + 1
    output.extend(f"xref\n0 {size}\n0000000000 65535 f \n".encode())
    for offset in offsets:
        output.extend(f"{offset:010d} 00000 n \n".encode())
    output.extend(f"trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n".encode())
    return bytes(output)


def write(path, text):
    data = render(text)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return path
