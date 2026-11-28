"""State files: atomic JSON, rotating JSONL logs, and single-instance locks.

Every file nightjar writes is written by ``tmp file + rename``, so a reader can
never observe a half-written report even if the machine loses power mid-write.
A watchdog that lies about the network in its last breath is worse than one
that crashes.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any


def atomic_write(path: Path, content: str) -> None:
    """Write ``content`` to ``path`` such that readers see old or new, never partial."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(content if content.endswith("\n") else content + "\n", encoding="utf-8")
    os.replace(tmp, path)


def write_json(path: Path, payload: Any) -> None:
    atomic_write(path, json.dumps(payload, ensure_ascii=False, indent=2))


def load_json(path: Path, default: Any = None) -> Any:
    """Read JSON, returning ``default`` for a missing or corrupt file.

    A truncated file is treated as "no data", not as a fault: the watchdog must
    not raise an alert because its own bookkeeping was cut off.
    """
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def append_jsonl(path: Path, payload: Any, rotate_bytes: int = 2 * 1024 * 1024) -> None:
    """Append one line, rolling the file to ``<name>.previous.jsonl`` when it grows too big."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.stat().st_size >= rotate_bytes:
        path.replace(path.with_name(path.name + ".previous"))
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False) + "\n")


def read_jsonl(path: Path) -> list[dict]:
    """Read a JSONL file, skipping unparseable lines instead of failing."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    rows = []
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def prune(pattern_paths: list[Path], older_than_days: float, now: float | None = None) -> int:
    """Delete files matching a glob whose mtime is older than the retention window."""
    now = now if now is not None else dt.datetime.now().timestamp()
    removed = 0
    for path in pattern_paths:
        try:
            if now - path.stat().st_mtime > older_than_days * 86400:
                path.unlink()
                removed += 1
        except OSError:
            continue
    return removed


@contextlib.contextmanager
def exclusive_lock(path: Path) -> Iterator[bool]:
    """Yield True when the lock was taken, False when another run owns it.

    Callers must no-op on False: two repair agents racing on one incident can
    start a service twice and then both believe they fixed it.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.umask(0o077)
    try:
        path.chmod(0o700)
    except OSError:
        pass
    return path
