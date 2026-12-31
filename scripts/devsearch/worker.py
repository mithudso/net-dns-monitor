"""One isolated embedding child for both query and document vectors."""

from __future__ import annotations

import multiprocessing
import socket
import time
from contextlib import suppress
from multiprocessing.connection import Connection
from pathlib import Path

from .encoder import MODEL_ID, Encoder


def _serve(pipe: Connection, directory: Path) -> None:
    model = Encoder(directory)
    try:
        while pipe.poll(90):
            try:
                texts = pipe.recv()
            except EOFError:
                return
            pipe.send(model.encode(texts))
    finally:
        model.close()
        pipe.close()


class Worker:
    def __init__(self, state: Path) -> None:
        self.state = state
        self.process = None
        self.pipe = None
        self.retry = 0.0
        self.error = ""

    def close(self) -> None:
        if self.pipe:
            self.pipe.close()
        if self.process:
            # A failed spawn leaves a Process object that cannot be joined.
            if self.process.pid is not None:
                self.process.join(0.1)
                if self.process.is_alive():
                    self.process.kill()
                    self.process.join()
            self.process.close()
        self.process = self.pipe = None

    def encode(self, texts: list[str]) -> list[bytes]:
        if not texts or time.monotonic() < self.retry or (self.state / "paused").exists():
            return []
        try:
            if not self.process or not self.process.is_alive():
                self.close()
                ctx = multiprocessing.get_context("spawn")
                self.pipe, child = ctx.Pipe()
                with child:
                    self.process = ctx.Process(
                        target=_serve, args=(child, self.state / "model"), daemon=True
                    )
                    self.process.start()
            self.pipe.send(texts)
            if not self.pipe.poll(20):
                raise TimeoutError
            result = self.pipe.recv()
            if len(result) != len(texts) or any(len(item) != 768 for item in result):
                raise ValueError
            self.error = ""
            return result
        except (OSError, TimeoutError, EOFError, ValueError, RuntimeError) as exc:
            self.error = type(exc).__name__
            self.close()
            self.retry = time.monotonic() + 30
            return []


def query_vector(state: Path, query: str) -> bytes:
    if (state / "paused").exists():
        return b""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(1.5)
            client.connect(str(state / "query.sock"))
            client.sendall(MODEL_ID.encode() + b"\n" + query.encode())
            client.shutdown(socket.SHUT_WR)
            with client.makefile("rb") as stream:
                data = stream.read(769)
            return data if len(data) == 768 else b""
    except OSError:
        return b""


def answer(server: socket.socket, worker: Worker, enabled: bool) -> bool:
    try:
        client, _ = server.accept()
    except BlockingIOError:
        return False
    with client, suppress(OSError, ValueError):
        client.settimeout(0.1)
        with client.makefile("rb") as stream:
            data = stream.read(4097)
        model, _, query = data.partition(b"\n")
        if enabled and model == MODEL_ID.encode() and 0 < len(query) <= 2048:
            result = worker.encode([query.decode()])
            if result:
                client.sendall(result[0])
    return True
