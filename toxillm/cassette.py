"""Offline VCR Cassette recorder/replayer with O(1) append persistence, crash recovery, and atomic compaction."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

logger = logging.getLogger("toxillm.cassette")


def compute_request_fingerprint(
    *,
    protocol: str,
    stream: bool,
    body: dict[str, Any],
) -> str:
    """Compute a deterministic request fingerprint ignoring ephemeral fields."""
    canonical = {
        "protocol": protocol,
        "stream": bool(stream),
        "model": body.get("model", ""),
        "messages": body.get("messages"),
        "input": body.get("input"),
        "system": body.get("system"),
        "instructions": body.get("instructions"),
        "tools": body.get("tools"),
    }
    blob = json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:24]


class VCRCassette:
    """Thread-safe JSONL cassette with O(1) append writes, truncated-tail recovery, and atomic compact."""

    def __init__(self, path: str | Path, *, fsync_each: bool = False) -> None:
        self.path = Path(path)
        self.fsync_each = bool(fsync_each)
        self._lock = threading.RLock()
        self._entries: dict[str, list[dict[str, Any]]] = {}
        self._cursors: dict[str, int] = {}
        self.recovered_truncated_lines: int = 0
        if self.path.is_file():
            self._load()

    def _load(self) -> None:
        self._entries.clear()
        self.recovered_truncated_lines = 0
        raw_lines = [
            line.strip()
            for line in self.path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip()
        ]
        total = len(raw_lines)
        for idx, line in enumerate(raw_lines):
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                if idx == total - 1:
                    self.recovered_truncated_lines += 1
                    logger.warning(
                        "Recovered truncated trailing JSONL line in cassette %s; run compact() to clean up.",
                        self.path,
                    )
                    break
                raise
            if not isinstance(row, dict) or "fingerprint" not in row:
                if idx == total - 1:
                    self.recovered_truncated_lines += 1
                    logger.warning("Skipped incomplete trailing cassette entry in %s.", self.path)
                    break
                raise ValueError(f"Invalid cassette record at line {idx + 1} in {self.path}")
            fp = str(row["fingerprint"])
            self._entries.setdefault(fp, []).append(row)

    def _append_line(self, entry: dict[str, Any]) -> None:
        """Append a single JSONL line in O(1) without rewriting earlier records."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8")
        with self.path.open("ab") as fh:
            fh.write(payload)
            fh.flush()
            if self.fsync_each:
                os.fsync(fh.fileno())

    def compact(self) -> int:
        """Atomically rewrite the cassette via same-directory tmp + fsync + os.replace."""
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            lines: list[str] = []
            for items in self._entries.values():
                for row in items:
                    lines.append(json.dumps(row, ensure_ascii=False))
            payload = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")

            fd, tmp_name = tempfile.mkstemp(dir=str(self.path.parent), prefix=".cassette_", suffix=".tmp")
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(payload)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_name, self.path)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
            self.recovered_truncated_lines = 0
            return len(lines)

    def record(
        self,
        *,
        fingerprint: str,
        protocol: str,
        stream: bool,
        model: str,
        status_code: int = 200,
        json_body: dict[str, Any] | None = None,
        sse_chunks: list[str] | None = None,
    ) -> dict[str, Any]:
        entry = {
            "fingerprint": fingerprint,
            "protocol": protocol,
            "stream": bool(stream),
            "model": model,
            "status_code": int(status_code),
            "json_body": json_body,
            "sse_chunks": sse_chunks,
        }
        with self._lock:
            self._entries.setdefault(fingerprint, []).append(entry)
            self._append_line(entry)
        return entry

    def replay(self, fingerprint: str) -> dict[str, Any] | None:
        with self._lock:
            items = self._entries.get(fingerprint)
            if not items:
                return None
            idx = self._cursors.get(fingerprint, 0)
            chosen = items[min(idx, len(items) - 1)]
            self._cursors[fingerprint] = idx + 1
            return chosen

    def reset_cursors(self) -> None:
        with self._lock:
            self._cursors.clear()

    def count(self) -> int:
        with self._lock:
            return sum(len(v) for v in self._entries.values())

    def summary_rows(self) -> list[dict[str, Any]]:
        with self._lock:
            rows: list[dict[str, Any]] = []
            for fp, items in self._entries.items():
                for item in items:
                    rows.append(
                        {
                            "fingerprint": fp,
                            "protocol": item.get("protocol"),
                            "model": item.get("model"),
                            "stream": bool(item.get("stream")),
                            "status_code": int(item.get("status_code", 200)),
                            "frames": len(item.get("sse_chunks") or []) if item.get("stream") else 1,
                        }
                    )
            return rows
