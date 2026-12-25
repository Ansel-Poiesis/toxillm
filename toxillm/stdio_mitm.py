"""Full-duplex asynchronous stdio MCP Man-in-the-Middle Chaos Wrapper (`toxillm mcp-wrap`).

Solves two real-world stdio MITM hazards:
1. Continuous background stderr draining prevents OS pipe buffer deadlocks (4KB on Windows).
2. Concurrent client->server & server->client pumps correlate responses by JSON-RPC ``id``
   while transparently forwarding server notifications (progress/logs/list_changed) and
   bidirectional server-initiated requests without frame desynchronization.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Optional, Sequence, TextIO

from toxillm.mcp_chaos import MCPChaosProxy
from toxillm.models import ChaosScenario
from toxillm.scenario import ChaosEngine
from toxillm.trace_recorder import ToxiTraceRecorder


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

    def send_message(self, payload: dict[str, Any]) -> None:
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

    def iter_stdout_messages(self):
        """Yield parsed JSON-RPC dicts from downstream stdout until EOF."""
        assert self._proc is not None and self._proc.stdout is not None
        for raw_line in self._proc.stdout:
            line = raw_line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue

    def close(self) -> None:
        if self._proc is None:
            return
        try:
            self.close_stdin()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
            if self._stderr_thread is not None:
                self._stderr_thread.join(timeout=1)
            if self._proc.stdout:
                self._proc.stdout.close()
            if self._proc.stderr:
                self._proc.stderr.close()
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
) -> list[dict[str, Any]]:
    """Run full-duplex JSON-RPC 2.0 stdio chaos MITM in front of a real MCP server command."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    err_stream = stderr
    tracer = ToxiTraceRecorder(trace_log_path) if trace_log_path else None
    engine = ChaosEngine(scenario, event_log_path=event_log_path)
    proxy = MCPChaosProxy(engine, trace_recorder=tracer, channel="mcp_jsonrpc")

    out_lock = threading.Lock()
    pending_lock = threading.Lock()
    pending_requests: dict[str, dict[str, Any]] = {}
    recorded_frames: list[dict[str, Any]] = []

    def _emit_to_client(frame: dict[str, Any]) -> None:
        with out_lock:
            recorded_frames.append(frame)
            out_stream.write(json.dumps(frame, ensure_ascii=False) + "\n")
            out_stream.flush()

    with SubprocessMCPBridge(command, cwd=cwd, err_stream=err_stream) as bridge:
        def _downstream_reader() -> None:
            for msg in bridge.iter_stdout_messages():
                msg_id = msg.get("id")
                is_response = ("result" in msg or "error" in msg) and msg_id is not None
                if is_response:
                    key = json.dumps(msg_id, sort_keys=True)
                    with pending_lock:
                        ctx_meta = pending_requests.pop(key, None)
                    if ctx_meta is not None:
                        msg, _ = proxy.apply_response_faults(msg, ctx_meta)
                # Server notifications (no id) or server-initiated requests pass straight through
                _emit_to_client(msg)

        reader_thread = threading.Thread(target=_downstream_reader, daemon=True)
        reader_thread.start()

        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                client_msg = json.loads(line)
            except json.JSONDecodeError:
                continue

            msg_id = client_msg.get("id")
            is_client_request = "method" in client_msg and msg_id is not None
            if is_client_request:
                mutated_req, _, ctx_meta = proxy.apply_request_faults(client_msg)
                key = json.dumps(msg_id, sort_keys=True)
                with pending_lock:
                    pending_requests[key] = ctx_meta
                bridge.send_message(mutated_req)
            else:
                # Notifications (no id) or client responses to server-initiated requests
                bridge.send_message(client_msg)

        bridge.close_stdin()
        reader_thread.join(timeout=10)

    return recorded_frames
