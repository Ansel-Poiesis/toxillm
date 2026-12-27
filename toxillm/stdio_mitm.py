"""Full-duplex asynchronous stdio MCP 2.0 Man-in-the-Middle Chaos Wrapper (`toxillm mcp-wrap`).

Solves real-world stdio MITM hazards:
1. Continuous background stderr draining prevents OS pipe buffer deadlocks (4KB on Windows).
2. Concurrent client->server & server->client pumps correlate both single JSON-RPC objects and
   JSON-RPC 2.0 batch arrays by ``id``, while forwarding unsolicited server notifications,
   live chaos notifications (e.g. ``notifications/tools/list_changed``), and bidirectional
   MCP 2025-06-18 server-initiated requests (elicitation/sampling).
3. Bounded TTL-evicting pending-request tracking with ``notifications/cancelled`` cleanup
   prevents memory leaks in long-running sessions.
4. Fast hung-child teardown guarantees sub-2.5s termination even if a child ignores stdin EOF.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import Any, Optional, TextIO

from toxillm.mcp_chaos import MCPChaosProxy
from toxillm.models import ChaosScenario
from toxillm.scenario import ChaosEngine
from toxillm.trace_recorder import ToxiTraceRecorder

DEFAULT_DRAIN_TIMEOUT_SEC = 1.5
DEFAULT_PENDING_TTL_SEC = 300.0
DEFAULT_MAX_PENDING = 4096


def _jsonrpc_id_key(req_id: Any) -> str:
    """Return a canonical collision-free lookup key distinguishing int 1 from str '1'."""
    return json.dumps(req_id, sort_keys=True, ensure_ascii=False)


class _PendingRequestTracker:
    """Thread-safe, bounded, TTL-evicting registry of in-flight JSON-RPC request metadata."""

    def __init__(
        self,
        *,
        ttl_sec: float = DEFAULT_PENDING_TTL_SEC,
        max_pending: int = DEFAULT_MAX_PENDING,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.ttl_sec = max(0.0, float(ttl_sec))
        self.max_pending = max(1, int(max_pending))
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[float, dict[str, Any]]] = {}
        self.drained_event = threading.Event()
        self.drained_event.set()
        self.evicted_count = 0
        self.cancelled_count = 0

    def _evict_expired_locked(self, now: float) -> None:
        if self.ttl_sec <= 0.0:
            return
        expired = [k for k, (ts, _) in self._entries.items() if (now - ts) > self.ttl_sec]
        for k in expired:
            del self._entries[k]
            self.evicted_count += 1

    def add(self, req_id: Any, ctx_meta: dict[str, Any]) -> str:
        key = _jsonrpc_id_key(req_id)
        with self._lock:
            now = self._clock()
            self._evict_expired_locked(now)
            # Refresh insertion order if key is reused
            self._entries.pop(key, None)
            while len(self._entries) >= self.max_pending:
                oldest_key = next(iter(self._entries))
                del self._entries[oldest_key]
                self.evicted_count += 1
            self._entries[key] = (now, ctx_meta)
            self.drained_event.clear()
        return key

    def pop(self, req_id: Any) -> dict[str, Any] | None:
        key = _jsonrpc_id_key(req_id)
        with self._lock:
            now = self._clock()
            entry = self._entries.pop(key, None)
            self._evict_expired_locked(now)
            if not self._entries:
                self.drained_event.set()
            if entry is None:
                return None
            ts, ctx_meta = entry
            if self.ttl_sec > 0.0 and (now - ts) > self.ttl_sec:
                self.evicted_count += 1
                return None
            return ctx_meta

    def cancel(self, req_id: Any) -> bool:
        key = _jsonrpc_id_key(req_id)
        with self._lock:
            removed = self._entries.pop(key, None) is not None
            if removed:
                self.cancelled_count += 1
            if not self._entries:
                self.drained_event.set()
            return removed

    def prune(self) -> int:
        with self._lock:
            before = len(self._entries)
            self._evict_expired_locked(self._clock())
            if not self._entries:
                self.drained_event.set()
            return before - len(self._entries)

    def is_empty(self) -> bool:
        with self._lock:
            self._evict_expired_locked(self._clock())
            if not self._entries:
                self.drained_event.set()
                return True
            return False

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def wait_drained(
        self,
        timeout: float,
        *,
        abort_event: threading.Event | None = None,
    ) -> bool:
        """Wait until all pending requests drain, ``abort_event`` fires, or ``timeout`` expires."""
        if self.is_empty():
            return True
        deadline = time.monotonic() + max(0.0, float(timeout))
        while True:
            if self.is_empty():
                return True
            if abort_event is not None and abort_event.is_set():
                return self.is_empty()
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                return self.is_empty()
            self.drained_event.wait(timeout=min(0.025, remaining))


class SubprocessMCPBridge:
    """Spawns a real downstream stdio MCP server with non-blocking stderr draining."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        cwd: Optional[Path] = None,
        err_stream: Optional[TextIO] = None,
    ) -> None:
        cmd = list(command)
        if cmd and cmd[0].lower() in {"python", "python3"}:
            cmd[0] = sys.executable
        self.command = cmd
        self.cwd = cwd
        self.err_stream = err_stream
        self._proc: Optional[subprocess.Popen[str]] = None
        self._stdin_lock = threading.Lock()
        self._stderr_lines: list[str] = []
        self._stderr_thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._proc is not None:
            return
        self._proc = subprocess.Popen(
            self.command,
            cwd=str(self.cwd) if self.cwd else None,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        self._stderr_thread = threading.Thread(target=self._drain_stderr, daemon=True)
        self._stderr_thread.start()

    def _drain_stderr(self) -> None:
        if self._proc is None or self._proc.stderr is None:
            return
        try:
            for line in self._proc.stderr:
                if len(self._stderr_lines) < 200:
                    self._stderr_lines.append(line)
                if self.err_stream is not None:
                    try:
                        self.err_stream.write(line)
                        self.err_stream.flush()
                    except Exception:
                        pass
        except Exception:
            pass

    @property
    def stderr_tail(self) -> str:
        return "".join(self._stderr_lines[-20:]).strip()

    def send_message(self, payload: dict[str, Any] | list[Any]) -> None:
        if self._proc is None:
            self.start()
        assert self._proc is not None and self._proc.stdin is not None
        line = json.dumps(payload, ensure_ascii=False) + "\n"
        with self._stdin_lock:
            self._proc.stdin.write(line)
            self._proc.stdin.flush()

    def close_stdin(self) -> None:
        if self._proc is None or self._proc.stdin is None:
            return
        with self._stdin_lock:
            try:
                self._proc.stdin.close()
            except Exception:
                pass

    def iter_stdout_messages(self) -> Iterator[dict[str, Any] | list[Any]]:
        """Yield parsed JSON-RPC objects or batch arrays from downstream stdout until EOF."""
        assert self._proc is not None and self._proc.stdout is not None
        try:
            for raw_line in self._proc.stdout:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    parsed = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(parsed, (dict, list)):
                    yield parsed
        except (ValueError, OSError):
            return

    def shutdown_process(
        self,
        *,
        wait_timeout: float = 0.8,
        terminate_timeout: float = 0.8,
    ) -> None:
        """Close stdin and ensure the child process exits promptly without closing stdout yet."""
        if self._proc is None:
            return
        self.close_stdin()
        if self._proc.poll() is not None:
            return
        try:
            self._proc.wait(timeout=max(0.0, float(wait_timeout)))
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            self._proc.terminate()
        except OSError:
            return
        try:
            self._proc.wait(timeout=max(0.0, float(terminate_timeout)))
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            self._proc.kill()
        except OSError:
            return
        try:
            self._proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            pass

    def close(
        self,
        *,
        wait_timeout: float = 0.8,
        terminate_timeout: float = 0.8,
    ) -> None:
        if self._proc is None:
            return
        try:
            self.shutdown_process(wait_timeout=wait_timeout, terminate_timeout=terminate_timeout)
            if self._stderr_thread is not None:
                self._stderr_thread.join(timeout=0.5)
            if self._proc.stdout:
                try:
                    self._proc.stdout.close()
                except Exception:
                    pass
            if self._proc.stderr:
                try:
                    self._proc.stderr.close()
                except Exception:
                    pass
        finally:
            self._proc = None

    def __enter__(self) -> "SubprocessMCPBridge":
        self.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


def run_stdio_mcp_wrapper(
    command: Sequence[str],
    scenario: ChaosScenario,
    *,
    event_log_path: Optional[Path] = None,
    trace_log_path: Optional[Path] = None,
    cwd: Optional[Path] = None,
    stdin: Optional[TextIO] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
    drain_timeout: float = DEFAULT_DRAIN_TIMEOUT_SEC,
    pending_ttl_sec: float = DEFAULT_PENDING_TTL_SEC,
    max_pending: int = DEFAULT_MAX_PENDING,
    redact: bool = True,
) -> list[Any]:
    """Run full-duplex JSON-RPC 2.0 stdio chaos MITM in front of a real MCP server command."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    err_stream = stderr
    tracer = ToxiTraceRecorder(trace_log_path, redact=redact) if trace_log_path else None
    engine = ChaosEngine(scenario, event_log_path=event_log_path, redact=redact)
    proxy = MCPChaosProxy(engine, trace_recorder=tracer, channel="mcp_jsonrpc", redact=redact)

    out_lock = threading.Lock()
    pending = _PendingRequestTracker(ttl_sec=pending_ttl_sec, max_pending=max_pending)
    server_pending = _PendingRequestTracker(ttl_sec=pending_ttl_sec, max_pending=max_pending)
    reader_done = threading.Event()
    recorded_frames: list[Any] = []

    def _emit_to_client(frame: dict[str, Any] | list[Any]) -> None:
        with out_lock:
            recorded_frames.append(frame)
            out_stream.write(json.dumps(frame, ensure_ascii=False) + "\n")
            out_stream.flush()

    def _flush_proxy_notifications() -> None:
        for notif in proxy.pop_notifications():
            _emit_to_client(notif)

    def _handle_client_cancel(msg: dict[str, Any]) -> None:
        if msg.get("method") == "notifications/cancelled":
            cparams = msg.get("params")
            if isinstance(cparams, dict) and cparams.get("requestId") is not None:
                pending.cancel(cparams["requestId"])

    def _prepare_client_dict(item: dict[str, Any]) -> dict[str, Any]:
        _handle_client_cancel(item)
        msg_id = item.get("id")
        is_client_request = "method" in item and msg_id is not None
        if is_client_request:
            mutated_req, _, ctx_meta = proxy.apply_request_faults(item)
            pending.add(msg_id, ctx_meta)
            _flush_proxy_notifications()
            return mutated_req

        is_client_response = ("result" in item or "error" in item) and msg_id is not None
        if is_client_response:
            srv_ctx = server_pending.pop(msg_id)
            if srv_ctx is not None:
                mutated_resp, _ = proxy.apply_response_faults(item, srv_ctx)
                _flush_proxy_notifications()
                return mutated_resp

        return item

    def _process_downstream_dict(item: dict[str, Any]) -> dict[str, Any]:
        msg_id = item.get("id")
        is_response = ("result" in item or "error" in item) and msg_id is not None
        if is_response:
            ctx_meta = pending.pop(msg_id)
            if ctx_meta is not None:
                item, _ = proxy.apply_response_faults(item, ctx_meta)
            return item

        is_server_request = "method" in item and msg_id is not None
        if is_server_request:
            mutated_req, _, srv_ctx = proxy.apply_request_faults(item)
            server_pending.add(msg_id, srv_ctx)
            return mutated_req

        # Unsolicited server notification (no id) passes straight through
        return item

    with SubprocessMCPBridge(command, cwd=cwd, err_stream=err_stream) as bridge:

        def _downstream_reader() -> None:
            try:
                for msg in bridge.iter_stdout_messages():
                    if isinstance(msg, list):
                        mutated_batch = [
                            _process_downstream_dict(item) if isinstance(item, dict) else item
                            for item in msg
                        ]
                        _emit_to_client(mutated_batch)
                    elif isinstance(msg, dict):
                        mutated_msg = _process_downstream_dict(msg)
                        _emit_to_client(mutated_msg)
                    else:
                        continue
                    _flush_proxy_notifications()
            finally:
                reader_done.set()
                pending.drained_event.set()

        reader_thread = threading.Thread(target=_downstream_reader, daemon=True)
        reader_thread.start()

        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                client_msg = json.loads(line)
            except json.JSONDecodeError as exc:
                _emit_to_client(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": "Parse error: invalid JSON"},
                    }
                )
                if err_stream is not None:
                    try:
                        err_stream.write(f"[toxillm mcp-wrap] JSON-RPC parse error: {exc}\n")
                        err_stream.flush()
                    except Exception:
                        pass
                continue

            if isinstance(client_msg, list):
                if not client_msg:
                    _emit_to_client(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32600, "message": "Invalid Request: empty batch"},
                        }
                    )
                    continue

                if not any(isinstance(item, dict) for item in client_msg):
                    _emit_to_client(
                        [
                            {
                                "jsonrpc": "2.0",
                                "id": None,
                                "error": {
                                    "code": -32600,
                                    "message": "Invalid Request: batch item must be a JSON object",
                                },
                            }
                            for _ in client_msg
                        ]
                    )
                    continue

                mutated_batch = [
                    _prepare_client_dict(item) if isinstance(item, dict) else item
                    for item in client_msg
                ]
                bridge.send_message(mutated_batch)
                continue

            if isinstance(client_msg, dict):
                prepared = _prepare_client_dict(client_msg)
                bridge.send_message(prepared)
                continue

            # JSON scalar/primitive (number, string, boolean, null) is invalid JSON-RPC 2.0
            _emit_to_client(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32600,
                        "message": "Invalid Request: expected JSON object or batch array",
                    },
                }
            )

        # Teardown order: close stdin -> brief drain while pending -> shutdown process -> join reader
        bridge.close_stdin()
        pending.wait_drained(drain_timeout, abort_event=reader_done)
        still_pending = not pending.is_empty()
        bridge.shutdown_process(
            wait_timeout=0.2 if still_pending else 0.8,
            terminate_timeout=0.8,
        )
        reader_thread.join(timeout=1.0)

    return recorded_frames
