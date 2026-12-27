"""Offline VCR Cassette recorder/replayer with O(1) append persistence, redaction, crash recovery, and atomic compaction."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

from toxillm.redaction import redact_payload, redact_text

logger = logging.getLogger("toxillm.cassette")

_OPTIONAL_FINGERPRINT_KEYS = (
    "response_format",
    "tool_choice",
    "temperature",
    "top_p",
    "contents",
    "systemInstruction",
    "system_instruction",
    "generationConfig",
)


def compute_request_fingerprint(
    *,
    protocol: str,
    stream: bool,
    body: dict[str, Any],
) -> str:
    """Compute a deterministic, collision-free request fingerprint ignoring ephemeral fields.

    Optional semantic keys (``response_format``, ``tool_choice``, ``temperature``, ``top_p``,
    and Gemini ``contents``/``systemInstruction``) are included only when present so legacy
    cassettes without those fields retain identical hashes.
    """
    canonical: dict[str, Any] = {
        "protocol": protocol,
        "stream": bool(stream),
        "model": body.get("model", ""),
        "messages": body.get("messages"),
        "input": body.get("input"),
        "system": body.get("system"),
        "instructions": body.get("instructions"),
        "tools": body.get("tools"),
    }
    for key in _OPTIONAL_FINGERPRINT_KEYS:
        if body.get(key) is not None:
            canonical[key] = body[key]
    blob = json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:24]


def _redact_sse_chunk(chunk: str) -> str:
    """Redact credentials inside an SSE frame (including JSON payloads and multi-line ``data:`` blocks)."""
    if not chunk:
        return chunk
    body = chunk.rstrip("\r\n")
    trailing = chunk[len(body) :]
    lines = body.splitlines()

    # Check if this frame is a multi-line data block representing one JSON payload
    data_indices = [idx for idx, ln in enumerate(lines) if ln.startswith("data:")]
    if len(data_indices) > 1:
        joined = "\n".join(
            (lines[idx][5:][1:] if lines[idx][5:].startswith(" ") else lines[idx][5:])
            for idx in data_indices
        ).strip()
        if joined and joined != "[DONE]":
            try:
                parsed = json.loads(joined)
            except json.JSONDecodeError:
                parsed = None
            if parsed is not None:
                redacted = redact_payload(parsed, enabled=True)
                prefix_lines = [
                    redact_text(lines[i], enabled=True)
                    for i in range(len(lines))
                    if i not in data_indices
                ]
                prefix_lines.append(f"data: {json.dumps(redacted, ensure_ascii=False)}")
                return "\n".join(prefix_lines) + trailing

    out_lines: list[str] = []
    for line in lines:
        if line.startswith("data:"):
            raw_data = line[5:].strip()
            if raw_data and raw_data != "[DONE]":
                try:
                    parsed = json.loads(raw_data)
                except json.JSONDecodeError:
                    out_lines.append(redact_text(line, enabled=True))
                else:
                    redacted = redact_payload(parsed, enabled=True)
                    out_lines.append(f"data: {json.dumps(redacted, ensure_ascii=False)}")
                continue
        out_lines.append(redact_text(line, enabled=True))
    return "\n".join(out_lines) + trailing


def _redistribute_redacted_pieces(originals: list[str], redacted_joined: str) -> list[str]:
    """Map a redacted concatenated stream back onto original chunk boundaries in O(N) time."""
    joined = "".join(originals)
    if redacted_joined == joined:
        return list(originals)

    orig_len = len(joined)
    red_len = len(redacted_joined)

    # Longest common prefix
    prefix_len = 0
    max_pref = min(orig_len, red_len)
    while prefix_len < max_pref and joined[prefix_len] == redacted_joined[prefix_len]:
        prefix_len += 1

    # Longest common suffix (disjoint from prefix)
    suffix_len = 0
    max_suf = min(orig_len - prefix_len, red_len - prefix_len)
    while (
        suffix_len < max_suf
        and joined[orig_len - 1 - suffix_len] == redacted_joined[red_len - 1 - suffix_len]
    ):
        suffix_len += 1

    change_start = prefix_len
    change_end = orig_len - suffix_len
    mid_redacted = redacted_joined[prefix_len : red_len - suffix_len]

    updated: list[str] = []
    pos = 0
    inserted_mid = False
    for piece in originals:
        start = pos
        end = pos + len(piece)
        pos = end
        if end <= change_start or start >= change_end:
            updated.append(piece)
            continue
        left = piece[: change_start - start] if start < change_start else ""
        right = piece[change_end - start :] if end > change_end else ""
        mid = ""
        if not inserted_mid:
            mid = mid_redacted
            inserted_mid = True
        updated.append(left + mid + right)

    if not inserted_mid and updated:
        updated[0] = mid_redacted + updated[0]
    return updated


def _extract_sse_delta_slots(
    obj: dict[str, Any],
    frame_idx: int,
    channels: dict[tuple[Any, ...], list[tuple[int, dict[str, Any], str]]],
) -> None:
    """Collect mutable text-delta slots across OpenAI Chat/Responses, Anthropic, and Gemini SSE frames."""
    choices = obj.get("choices")
    if isinstance(choices, list):
        for c_idx, ch in enumerate(choices):
            if not isinstance(ch, dict):
                continue
            delta = ch.get("delta")
            if not isinstance(delta, dict):
                continue
            if isinstance(delta.get("content"), str):
                channels.setdefault(("oai_content", c_idx), []).append((frame_idx, delta, "content"))
            if isinstance(delta.get("reasoning_content"), str):
                channels.setdefault(("oai_reasoning", c_idx), []).append(
                    (frame_idx, delta, "reasoning_content")
                )
            tcs = delta.get("tool_calls")
            if isinstance(tcs, list):
                for t_idx, tc in enumerate(tcs):
                    if not isinstance(tc, dict):
                        continue
                    fn = tc.get("function")
                    if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                        tc_key = tc.get("index", t_idx)
                        channels.setdefault(("oai_tool_args", c_idx, tc_key), []).append(
                            (frame_idx, fn, "arguments")
                        )

    ev_type = obj.get("type")
    if (
        ev_type
        in (
            "response.output_text.delta",
            "response.function_call_arguments.delta",
            "response.reasoning_summary_text.delta",
        )
        and isinstance(obj.get("delta"), str)
    ):
        slot_id = obj.get("call_id") or obj.get("item_id") or obj.get("output_index", 0)
        channels.setdefault(("oai_resp", ev_type, slot_id), []).append((frame_idx, obj, "delta"))

    if ev_type == "content_block_delta" and isinstance(obj.get("delta"), dict):
        delta = obj["delta"]
        blk_idx = obj.get("index", 0)
        for dfield in ("text", "thinking", "partial_json"):
            if isinstance(delta.get(dfield), str):
                channels.setdefault(("anth", blk_idx, dfield), []).append((frame_idx, delta, dfield))

    candidates = obj.get("candidates")
    if isinstance(candidates, list):
        for c_idx, cand in enumerate(candidates):
            if not isinstance(cand, dict):
                continue
            content = cand.get("content")
            if not isinstance(content, dict):
                continue
            parts = content.get("parts")
            if not isinstance(parts, list):
                continue
            for part in parts:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    kind = "gemini_thought" if part.get("thought") is True else "gemini_text"
                    channels.setdefault((kind, c_idx), []).append((frame_idx, part, "text"))


def _redact_sse_chunks(chunks: list[str]) -> list[str]:
    """Redact credentials both per-frame AND across adjacent SSE token chunk boundaries."""
    redacted = [_redact_sse_chunk(chunk) for chunk in chunks]
    if len(redacted) < 2:
        return redacted

    frame_meta: list[tuple[list[str], str, dict[str, Any] | None, str | None]] = []
    json_channels: dict[tuple[Any, ...], list[tuple[int, dict[str, Any], str]]] = {}
    raw_data_slots: list[tuple[int, str]] = []

    for idx, chunk in enumerate(redacted):
        body = chunk.rstrip("\r\n")
        trailing = chunk[len(body) :]
        lines = body.splitlines()
        data_indices = [i for i, ln in enumerate(lines) if ln.startswith("data:")]
        if not data_indices:
            frame_meta.append((lines, trailing, None, None))
            continue

        joined_data = "\n".join(
            (lines[i][5:][1:] if lines[i][5:].startswith(" ") else lines[i][5:])
            for i in data_indices
        ).strip()
        prefix_lines = [lines[i] for i in range(len(lines)) if i not in data_indices]
        if not joined_data or joined_data == "[DONE]":
            frame_meta.append((prefix_lines, trailing, None, None))
            continue

        try:
            parsed = json.loads(joined_data)
        except json.JSONDecodeError:
            frame_meta.append((prefix_lines, trailing, None, joined_data))
            raw_data_slots.append((idx, joined_data))
            continue

        if isinstance(parsed, dict):
            frame_meta.append((prefix_lines, trailing, parsed, None))
            _extract_sse_delta_slots(parsed, idx, json_channels)
        else:
            frame_meta.append((prefix_lines, trailing, None, None))

    dirty_json_frames: set[int] = set()
    for slots in json_channels.values():
        if len(slots) < 2:
            continue
        originals = [container[key] for _, container, key in slots]
        joined = "".join(originals)
        redacted_joined = redact_text(joined, enabled=True)
        if redacted_joined == joined:
            continue
        replacements = _redistribute_redacted_pieces(originals, redacted_joined)
        for (f_idx, container, key), new_val in zip(slots, replacements):
            if container[key] != new_val:
                container[key] = new_val
                dirty_json_frames.add(f_idx)

    for f_idx in dirty_json_frames:
        prefix_lines, trailing, parsed_obj, _ = frame_meta[f_idx]
        if parsed_obj is not None:
            out_lines = list(prefix_lines)
            out_lines.append(f"data: {json.dumps(parsed_obj, ensure_ascii=False)}")
            redacted[f_idx] = "\n".join(out_lines) + trailing

    if len(raw_data_slots) >= 2:
        raw_originals = [val for _, val in raw_data_slots]
        raw_joined = "".join(raw_originals)
        raw_redacted = redact_text(raw_joined, enabled=True)
        if raw_redacted != raw_joined:
            raw_replacements = _redistribute_redacted_pieces(raw_originals, raw_redacted)
            for (f_idx, old_val), new_val in zip(raw_data_slots, raw_replacements):
                if new_val != old_val:
                    prefix_lines, trailing, _, _ = frame_meta[f_idx]
                    out_lines = list(prefix_lines)
                    out_lines.append(f"data: {new_val}")
                    redacted[f_idx] = "\n".join(out_lines) + trailing

    return redacted


class VCRCassette:
    """Thread-safe JSONL cassette with O(1) append writes, secret redaction, truncated-tail recovery, and atomic compact."""

    def __init__(
        self,
        path: str | Path,
        *,
        fsync_each: bool = False,
        redact: bool = True,
    ) -> None:
        self.path = Path(path)
        self.fsync_each = bool(fsync_each)
        self.redact = bool(redact)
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
        redact: bool | None = None,
    ) -> dict[str, Any]:
        should_redact = self.redact if redact is None else bool(redact)
        stored_json = (
            redact_payload(json_body, enabled=True)
            if (should_redact and json_body is not None)
            else json_body
        )
        stored_sse = (
            _redact_sse_chunks(sse_chunks)
            if (should_redact and sse_chunks is not None)
            else sse_chunks
        )
        entry = {
            "fingerprint": fingerprint,
            "protocol": protocol,
            "stream": bool(stream),
            "model": model,
            "status_code": int(status_code),
            "json_body": stored_json,
            "sse_chunks": stored_sse,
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
