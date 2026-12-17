#!/usr/bin/env python3
"""Minimal pure-stdlib stdio MCP client (newline-delimited JSON-RPC 2.0)."""

from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional

PROTOCOL_VERSION = "2025-06-18"
DEFAULT_TIMEOUT_S = 30.0


class McpClientError(Exception):
    pass


def _read_json_line_with_timeout(proc: subprocess.Popen, expected_id: int, deadline: float) -> dict:
    """Read NDJSON lines from proc.stdout until a response matching expected_id arrives."""
    buf: List[str] = []
    err_holder: List[str] = []

    def _drain_stderr() -> None:
        if proc.stderr is None:
            return
        try:
            data = proc.stderr.read()
            if data:
                err_holder.append(data.decode("utf-8", errors="replace").strip())
        except Exception:
            pass

    err_thread = threading.Thread(target=_drain_stderr, daemon=True)
    err_thread.start()

    while time.monotonic() < deadline:
        line_bytes = proc.stdout.readline() if proc.stdout is not None else b""
        if not line_bytes:
            if proc.poll() is not None:
                err_thread.join(timeout=0.3)
                stderr_text = "\n".join(err_holder).strip()
                raise McpClientError(
                    "MCP server exited prematurely (code=%s)%s"
                    % (proc.returncode, f": {stderr_text}" if stderr_text else "")
                )
            time.sleep(0.02)
            continue
        raw = line_bytes.decode("utf-8", errors="replace").strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            buf.append(raw)
            continue
        if isinstance(msg, dict) and msg.get("id") == expected_id:
            if "error" in msg and msg["error"] is not None:
                raise McpClientError("MCP error: %s" % json.dumps(msg["error"], ensure_ascii=False))
            return msg.get("result", {})

    raise McpClientError("Timed out waiting for MCP response (id=%s)" % expected_id)


def _send_json(proc: subprocess.Popen, payload: dict) -> None:
    if proc.stdin is None:
        raise McpClientError("MCP server stdin is not available")
    encoded = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
    proc.stdin.write(encoded)
    proc.stdin.flush()


def _spawn_server(server_cfg: dict) -> subprocess.Popen:
    cmd = server_cfg.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        raise McpClientError("MCP server config requires a non-empty 'command'")
    args = [str(a) for a in server_cfg.get("args", [])]
    cwd = server_cfg.get("cwd") or None
    env = os.environ.copy()
    extra_env = server_cfg.get("env")
    if isinstance(extra_env, dict):
        for k, v in extra_env.items():
            env[str(k)] = str(v)
    kwargs: Dict[str, Any] = {}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.Popen(
        [cmd, *args],
        cwd=cwd,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
        **kwargs,
    )


def _close_server(proc: subprocess.Popen) -> None:
    try:
        if proc.stdin is not None:
            proc.stdin.close()
    except Exception:
        pass
    try:
        proc.terminate()
        proc.wait(timeout=2.0)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _run_session(server_cfg: dict, method: str, params: Optional[dict], timeout_s: float) -> Any:
    deadline = time.monotonic() + max(1.0, timeout_s)
    proc = _spawn_server(server_cfg)
    try:
        _send_json(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "gemini-desktop-bridge", "version": "0.4.0"},
                },
            },
        )
        _read_json_line_with_timeout(proc, 1, deadline)
        _send_json(
            proc,
            {
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
                "params": {},
            },
        )
        req: Dict[str, Any] = {"jsonrpc": "2.0", "id": 2, "method": method}
        if params is not None:
            req["params"] = params
        _send_json(proc, req)
        return _read_json_line_with_timeout(proc, 2, deadline)
    finally:
        _close_server(proc)


def list_tools(server_cfg: dict, timeout_s: float = DEFAULT_TIMEOUT_S) -> dict:
    return _run_session(server_cfg, "tools/list", {}, timeout_s)


def call_tool(
    server_cfg: dict,
    tool_name: str,
    arguments: Optional[dict] = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> dict:
    return _run_session(
        server_cfg,
        "tools/call",
        {"name": tool_name, "arguments": arguments or {}},
        timeout_s,
    )
