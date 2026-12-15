"""Pinned Jina code embeddings. Only the explicit installer accesses the network."""

import argparse
import hashlib
import os
import sys
import tempfile
import urllib.request
from pathlib import Path

REVISION = "516f4baf13dec4ddddda8631e019b5737c8bc250"
BASE_URL = f"https://huggingface.co/jinaai/jina-embeddings-v2-base-code/resolve/{REVISION}"
# Upstream SHA-256s and byte lengths. No repository-supplied Python is executed.
ASSETS = {
    "tokenizer.json": (
        2561316,
        "b01c78a902aa4facb2f47f95449f48e2f7bbfea5d2472ee2f6ce92323c6f86e5",
    ),
    "onnx/model_quantized.onnx": (
        161895621,
        "ed45870251c9f0cf656e78aab0d37a23489066df8a222bb1c8caf8a45f2cb16d",
    ),
}
MODEL_ID = f"jina-v2-base-code/{REVISION}/onnx-q8-ort1.32.0/plain-384-mean-l2-i8-v1"
DIMENSIONS = 768
MAX_BATCH = 4
MAX_INPUT_BYTES = 65536
WINDOW = 382  # RoBERTa adds a start and end token.


def _verified(path: Path, asset: str) -> bytes:
    size, digest = ASSETS[asset]
    with path.open("rb") as stream:
        data = stream.read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"invalid model asset: {asset}")
    return data


def install(directory: Path) -> None:
    """Download only pinned data artifacts. Never replace a mismatched existing file."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    for asset, (size, digest) in ASSETS.items():
        path = directory / Path(asset).name
        if path.exists():
            _verified(path, asset)
            continue
        # A concurrent installer or interrupted transfer must never expose partial data.
        with tempfile.NamedTemporaryFile(dir=directory) as tmp:
            check = hashlib.sha256()
            with urllib.request.urlopen(f"{BASE_URL}/{asset}", timeout=60) as response:
                while block := response.read(1 << 20):
                    if tmp.tell() + len(block) > size:
                        raise ValueError(f"oversize model asset: {asset}")
                    check.update(block)
                    tmp.write(block)
            if tmp.tell() != size or check.hexdigest() != digest:
                raise ValueError(f"invalid model asset: {asset}")
            tmp.flush()
            os.fsync(tmp.fileno())
            os.link(tmp.name, path)


class Encoder:
    """Single-worker CPU encoder with a bounded graph input and no model server."""

    fingerprint = MODEL_ID

    def __init__(self, model_dir: Path) -> None:
        # Set before importing native libraries in the dedicated child process.
        for key in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "VECLIB_MAXIMUM_THREADS"):
            os.environ[key] = "1"
        os.environ["TOKENIZERS_PARALLELISM"] = "false"
        import onnxruntime as ort
        from tokenizers import Tokenizer

        options = ort.SessionOptions()
        options.intra_op_num_threads = 2
        options.inter_op_num_threads = 1
        options.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        options.add_session_config_entry("session.intra_op.allow_spinning", "0")
        options.enable_cpu_mem_arena = False
        self.tokenizer = Tokenizer.from_str(
            _verified(model_dir / "tokenizer.json", "tokenizer.json").decode()
        )
        self.tokenizer.no_truncation()
        self.tokenizer.no_padding()
        # Load verified bytes, so a path replacement cannot substitute a different graph.
        self.session = ort.InferenceSession(
            _verified(model_dir / "model_quantized.onnx", "onnx/model_quantized.onnx"),
            sess_options=options,
            providers=["CPUExecutionProvider"],
        )
        if self.session.get_providers() != ["CPUExecutionProvider"]:
            raise RuntimeError("unexpected encoder execution provider")

    def close(self) -> None:
        self.session = None
        self.tokenizer = None

    def encode(self, texts: list[str]) -> list[bytes]:
        """Mean pool all unpadded token states, normalize once and return signed int8."""
        import numpy as np

        if self.session is None:
            raise RuntimeError("encoder closed")
        if not texts:
            return []
        if len(texts) > MAX_BATCH or any(
            len(text) > MAX_INPUT_BYTES or len(text.encode()) > MAX_INPUT_BYTES for text in texts
        ):
            raise ValueError("encoder input exceeds batch or byte limit")
        # The pinned tokenizer maps <s>, <pad>, </s> to 0, 1 and 2 respectively.
        windows = []
        for i, text in enumerate(texts):
            ids = self.tokenizer.encode(text, add_special_tokens=False).ids
            for start in range(0, max(1, len(ids)), WINDOW):
                windows.append((i, [0, *ids[start : start + WINDOW], 2]))
        pooled = np.zeros((len(texts), DIMENSIONS), dtype=np.float32)
        for offset in range(0, len(windows), MAX_BATCH):
            batch = windows[offset : offset + MAX_BATCH]
            inputs = np.ones((len(batch), max(len(ids) for _, ids in batch)), dtype=np.int64)
            masks = np.zeros_like(inputs)
            for j, (_, ids) in enumerate(batch):
                inputs[j, : len(ids)] = ids
                masks[j, : len(ids)] = 1
            states = self.session.run(
                ["last_hidden_state"], {"input_ids": inputs, "attention_mask": masks}
            )[0]
            for j, (i, ids) in enumerate(batch):
                pooled[i] += states[j, : len(ids)].sum(axis=0)
        # Dividing by the total token count before L2 normalization would cancel.
        norms = np.linalg.norm(pooled, axis=1, keepdims=True)
        if not np.all(np.isfinite(norms) & (norms > 0)):
            raise ValueError("invalid encoder vector")
        quantized = np.rint(127 * pooled / norms).astype(np.int8)
        return [row.tobytes() for row in quantized]


def main() -> int:
    parser = argparse.ArgumentParser(description="Install pinned Jina ONNX assets")
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        install(args.directory)
    except (OSError, ValueError) as exc:
        print(f"Model installation failed ({type(exc).__name__})", file=sys.stderr)
        return 1
    print(f"Verified {MODEL_ID}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
