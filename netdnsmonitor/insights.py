"""Compare recorded incidents locally, with an optional on-device explanation."""

import json
import re
from collections import Counter
from http.client import HTTPConnection
from typing import Callable

# The preview is already safe to share, but the model needs neither exact dates
# nor free text. Only parse measurements from incident_history's fixed rows.
_ROW = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2} ([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9] UTC · "
    r"(DNS|Network|Ping|Probe threshold|Unclassified|Unknown detector) · "
    r"([0-9]{1,9}[hms](?: [0-9]{1,2}[ms]){0,2})$",
    re.MULTILINE,
)
_LIMIT = 1_000_000


def _post(connection: Callable, path: str, body: dict) -> dict:
    # A literal loopback connection bypasses proxies and never follows redirects.
    client = connection("127.0.0.1", 11434, timeout=30)
    try:
        client.request(
            "POST", path, json.dumps(body).encode(), {"Content-Type": "application/json"}
        )
        response = client.getresponse()
        if response.status != 200:
            raise ValueError
        raw = response.read(_LIMIT + 1)
        if len(raw) > _LIMIT:
            raise ValueError
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get("error"):
            raise ValueError
        return data
    finally:
        client.close()


def _local(model: str, measurements: dict, connection: Callable) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_./:-]{1,128}", model) or "cloud" in model.lower():
        raise ValueError
    info = _post(connection, "/api/show", {"model": model})
    details = info.get("details")
    if not isinstance(details, dict) or details.get("format") != "gguf":
        raise ValueError
    if any(node.get(key) for node in (info, details) for key in ("remote_model", "remote_host")):
        raise ValueError
    result = _post(
        connection,
        "/api/generate",
        {
            "model": model,
            "stream": False,
            "system": (
                "Compare only the recorded incident counts and durations. In one short "
                "sentence, describe an observed pattern or say there is too little evidence "
                "to identify one. In a second short sentence, suggest one read-only check. "
                "Coverage is unknown. Do not infer a cause, recovery or successful repair. "
                "Do not provide commands, links or instructions to change settings."
            ),
            "prompt": json.dumps(measurements),
            "options": {"num_predict": 180, "temperature": 0.2},
        },
    )
    if result.get("done") is not True or not isinstance(result.get("response"), str):
        raise ValueError
    response = " ".join(result["response"].split())
    if not response:
        raise ValueError
    return response[:1000]


def explain(
    preview: str, patterns: str, model: str = "", *, connection: Callable = HTTPConnection
) -> str:
    """Explain a selection, newest incident first. Calling this never pulls a model."""
    rows = _ROW.findall(preview)
    if not rows:
        return (
            "No recorded incidents in this selection. More readings are needed to compare outages."
        )
    hour, layer, latest = rows[0]
    counts = Counter(row[1] for row in rows)
    previous = next((duration for _, label, duration in rows[1:] if label == layer), None)
    lines = [f"Latest detection · {layer} · {latest} observed"]
    if previous:
        lines.append(f"Previous {layer} detection · {previous} observed")
    else:
        lines.append("No earlier detection of the same kind in this selection.")
    repeated = [f"{label} × {count}" for label, count in sorted(counts.items()) if count > 1]
    if repeated:
        lines.append("Repeated detections · " + ", ".join(repeated))
    elif patterns == "No repeated detections in this selection.":
        lines.append(patterns)
    same_hour = sum(h == hour and label == layer for h, label, _ in rows)
    if same_hour > 1:
        lines.append(f"{same_hour} {layer} detections began in the hour starting at {hour}:00 UTC.")
    lines.append("Retained observations alone cannot establish the cause or prove a repair worked.")
    lines.append(
        {
            "DNS": "Compare name resolution and connectivity by address on a second device.",
            "Network": "Check the gateway and a second device before attributing the outage to the provider.",
            "Ping": "Compare the ping target with the DNS and connection probes. Some hosts ignore ping.",
        }.get(layer, "Check the probe results in Diagnostics before choosing a repair.")
    )
    if model:
        try:
            advice = _local(
                model,
                {
                    "detections": dict(counts),
                    "latest_layer": layer,
                    "latest_elapsed": latest,
                    "previous_same_layer_elapsed": previous,
                },
                connection,
            )
            lines.append(f"Local model hypothesis · {advice}")
        except Exception:  # noqa: BLE001 - never return an exception body or server payload
            lines.append(
                "Local model unavailable. Check that Ollama is running and the model is installed locally."
            )
    return "\n".join(lines)
