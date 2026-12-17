#!/usr/bin/env python3
"""Dual-transport MCP client & configuration manager for gemini-desktop-bridge.

Features:
- Transports:
  1. `stdio`: Local child process speaking newline-delimited JSON-RPC 2.0, with
     automatic Windows `.cmd`/`.exe` executable resolution (`npx`, `uvx`, `npm`)
     and optional Keep-Alive persistent session pooling (auto-reconnect on crash,
     graceful hot-reload on config edit/disable).
  2. `http`: Streamable HTTP MCP client supporting both `application/json` and
     `text/event-stream` (SSE) responses, `mcp-session-id` tracking, custom
     headers, and Bearer token authentication.
- Secret Isolation:
  - HTTP `bearer_token` and sensitive `env` keys (`*KEY*`, `*TOKEN*`, `*SECRET*`,
    `*PASSWORD*`, `*AUTH*`) are stored separately in `.mcp_secrets.json` (excluded
    by `.gitignore`) so `config.json` stays safe to share or inspect.
- Importers & Dynamic Manifest Catalog:
  - Parse standard Claude Desktop / Cursor `{"mcpServers": ...}` JSON snippets
    or `gemini-desktop-bridge` `mcp_servers` maps.
  - Export `mcp_catalog` summary of enabled servers & discovered tools so
    `.mcp/manifest.json` gives the cloud model zero-roundtrip tool visibility.
"""

from __future__ import annotations

import json
import os
import queue
import re
import shutil
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

PROTOCOL_VERSION = "2025-03-26"
DEFAULT_TIMEOUT_MS = 30_000
MCP_SECRETS_FILE = ".mcp_secrets.json"

_SERVER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SECRET_KEY_RE = re.compile(r"(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|CREDENTIAL|PRIVATE_?KEY)", re.IGNORECASE)


class McpError(Exception):
    pass


def is_valid_server_id(server_id: str) -> bool:
    return bool(isinstance(server_id, str) and _SERVER_ID_RE.match(server_id.strip()))


def is_secret_env_name(name: str) -> bool:
    return bool(_SECRET_KEY_RE.search(name or ""))


def resolve_executable(command: str, cwd: Optional[str] = None) -> str:
    """Resolve bare commands like `npx`, `uvx`, `npm`, `node` on Windows to `.cmd`/`.exe`."""
    cmd = (command or "").strip().strip("\"'")
    if not cmd:
        raise McpError("MCP stdio command 不能为空")
    p = Path(cmd).expanduser()
    if p.is_file():
        return str(p)
    if cwd:
        cand = Path(cwd) / cmd
        if cand.is_file():
            return str(cand)
    found = shutil.which(cmd)
    if found:
        return found
    return cmd


def _validate_http_url(url: str) -> str:
    u = (url or "").strip()
    parsed = urllib.parse.urlparse(u)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise McpError(f"无效的 HTTP MCP 地址: {u!r}（需以 http 或 https 开头）")
    return u


def normalize_server_entry(server_id: str, raw: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize a legacy or rich MCP server dict into canonical form."""
    sid = server_id.strip()
    if not is_valid_server_id(sid):
        raise McpError(f"服务 ID {sid!r} 不合法（需 1~64 位字母数字开头，仅含字母/数字/._-）")
    if not isinstance(raw, dict):
        raise McpError("MCP 服务配置必须是 JSON 对象")

    transport = str(raw.get("transport") or "").strip().lower()
    if transport not in ("stdio", "http"):
        transport = "http" if (raw.get("url") and not raw.get("command")) else "stdio"

    enabled = bool(raw.get("enabled", True))
    description = str(raw.get("description") or "").strip()
    approval = str(raw.get("approval") or "trusted").strip().lower()
    if approval not in ("trusted", "ask"):
        approval = "trusted"
    keep_alive = bool(raw.get("keep_alive", True))
    try:
        timeout_ms = max(2000, min(300_000, int(raw.get("timeout_ms") or raw.get("timeoutMs") or DEFAULT_TIMEOUT_MS)))
    except (TypeError, ValueError):
        timeout_ms = DEFAULT_TIMEOUT_MS

    entry: Dict[str, Any] = {
        "id": sid,
        "enabled": enabled,
        "transport": transport,
        "description": description,
        "approval": approval,
        "keep_alive": keep_alive,
        "timeout_ms": timeout_ms,
    }

    if transport == "stdio":
        cmd = str(raw.get("command") or "").strip()
        if not cmd:
            raise McpError(f"MCP 服务 [{sid}] (stdio) 缺少 command 字段")
        raw_args = raw.get("args") or []
        if isinstance(raw_args, str):
            args = [x for x in raw_args.splitlines() if x.strip()]
        elif isinstance(raw_args, list):
            args = [str(x) for x in raw_args]
        else:
            args = []
        cwd = str(raw.get("cwd") or "").strip()
        raw_env = raw.get("env") if isinstance(raw.get("env"), dict) else {}
        env = {str(k).strip(): str(v) for k, v in raw_env.items() if str(k).strip()}
        entry["command"] = cmd
        entry["args"] = args
        if cwd:
            entry["cwd"] = cwd
        if env:
            entry["env"] = env
        if isinstance(raw.get("secret_env_keys"), list):
            entry["secret_env_keys"] = [str(x) for x in raw["secret_env_keys"] if str(x).strip()]
    else:
        url = _validate_http_url(str(raw.get("url") or ""))
        raw_headers = raw.get("headers") if isinstance(raw.get("headers"), dict) else {}
        headers = {str(k).strip(): str(v) for k, v in raw_headers.items() if str(k).strip()}
        entry["url"] = url
        if headers:
            entry["headers"] = headers
        if raw.get("has_bearer_token") or raw.get("hasAuthHeader"):
            entry["has_bearer_token"] = True

    return entry


# ---------------------------------------------------------------------------
# Persistent / One-Shot Stdio Session
# ---------------------------------------------------------------------------


class _StdioConnection:
    """Thread-safe JSON-RPC 2.0 stdio client supporting keep-alive reuse."""

    def __init__(self, server_cfg: Dict[str, Any], effective_env: Dict[str, str]):
        self.server_cfg = dict(server_cfg)
        self.effective_env = dict(effective_env)
        self._io_lock = threading.Lock()
        self._resp_lock = threading.Lock()
        self._responses: Dict[int, Dict[str, Any]] = {}
        self._waiters: Dict[int, threading.Event] = {}
        self._stderr_tail: List[str] = []
        self._proc: Optional[subprocess.Popen] = None
        self._seq = 0
        self._initialized = False
        self._closed = False

    def _next_id(self) -> int:
        self._seq += 1
        return self._seq

    def alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None and not self._closed

    def _start_and_handshake(self, timeout_s: float) -> None:
        cwd = self.server_cfg.get("cwd") or None
        if cwd and not Path(cwd).is_dir():
            raise McpError(f"工作目录不存在: {cwd}")
        exe = resolve_executable(self.server_cfg["command"], cwd=cwd)
        args = [str(a) for a in self.server_cfg.get("args", [])]

        env = os.environ.copy()
        env.update(self.effective_env)

        kwargs: Dict[str, Any] = {}
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        try:
            proc = subprocess.Popen(
                [exe, *args],
                cwd=cwd,
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                **kwargs,
            )
        except OSError as exc:
            raise McpError(f"启动进程失败 ({exe}): {exc}") from exc

        self._proc = proc
        self._initialized = False

        threading.Thread(target=self._stdout_reader, args=(proc,), daemon=True).start()
        threading.Thread(target=self._stderr_reader, args=(proc,), daemon=True).start()

        init_id = self._next_id()
        self._send(
            {
                "jsonrpc": "2.0",
                "id": init_id,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "gemini-desktop-bridge", "version": "0.4.0"},
                },
            }
        )
        self._wait_response(init_id, timeout_s)
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        self._initialized = True

    def _stdout_reader(self, proc: subprocess.Popen) -> None:
        if proc.stdout is None:
            return
        while True:
            try:
                line = proc.stdout.readline()
            except Exception:
                break
            if not line:
                break
            raw = line.decode("utf-8", errors="replace").strip()
            if not raw:
                continue
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict) and isinstance(msg.get("id"), int):
                rid = msg["id"]
                with self._resp_lock:
                    self._responses[rid] = msg
                    ev = self._waiters.get(rid)
                    if ev is not None:
                        ev.set()
        # Wake any pending waiters on EOF
        with self._resp_lock:
            for ev in self._waiters.values():
                ev.set()

    def _stderr_reader(self, proc: subprocess.Popen) -> None:
        if proc.stderr is None:
            return
        while True:
            try:
                line = proc.stderr.readline()
            except Exception:
                break
            if not line:
                break
            txt = line.decode("utf-8", errors="replace").rstrip()
            if txt:
                self._stderr_tail.append(txt)
                if len(self._stderr_tail) > 25:
                    self._stderr_tail = self._stderr_tail[-25:]

    def _send(self, payload: Dict[str, Any]) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.poll() is not None:
            raise McpError("MCP stdio 进程未运行")
        data = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        proc.stdin.write(data)
        proc.stdin.flush()

    def _wait_response(self, req_id: int, timeout_s: float) -> Any:
        ev = threading.Event()
        with self._resp_lock:
            if req_id in self._responses:
                ev.set()
            else:
                self._waiters[req_id] = ev
        try:
            signaled = ev.wait(timeout=max(1.0, timeout_s))
            with self._resp_lock:
                msg = self._responses.pop(req_id, None)
            if msg is not None:
                if msg.get("error") is not None:
                    raise McpError(f"MCP 错误: {json.dumps(msg['error'], ensure_ascii=False)}")
                return msg.get("result", {})
            if self._proc is not None and self._proc.poll() is not None:
                err_tail = " | ".join(self._stderr_tail[-5:])
                raise McpError(
                    f"MCP 进程异常退出 (code={self._proc.returncode})" + (f": {err_tail}" if err_tail else "")
                )
            if not signaled:
                raise McpError(f"等待 MCP 响应超时 ({timeout_s:.1f}s)")
            raise McpError("MCP 连接在返回响应前已关闭")
        finally:
            with self._resp_lock:
                self._waiters.pop(req_id, None)

    def request(self, method: str, params: Optional[Dict[str, Any]], timeout_s: float) -> Any:
        with self._io_lock:
            if not self.alive() or not self._initialized:
                self.close()
                self._closed = False
                self._start_and_handshake(timeout_s)
            req_id = self._next_id()
            req: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
            if params is not None:
                req["params"] = params
            self._send(req)
            return self._wait_response(req_id, timeout_s)

    def close(self) -> None:
        self._closed = True
        proc = self._proc
        self._proc = None
        self._initialized = False
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except Exception:
            pass
        try:
            proc.terminate()
            proc.wait(timeout=1.5)
        except Exception:
            if os.name == "nt" and proc.pid:
                try:
                    subprocess.run(
                        ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=3,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    )
                except Exception:
                    pass
            else:
                try:
                    proc.kill()
                except Exception:
                    pass


# ---------------------------------------------------------------------------
# Streamable HTTP Session (JSON + SSE + Mcp-Session-Id)
# ---------------------------------------------------------------------------


def parse_sse_jsonrpc(raw_sse: str, expected_id: Optional[int] = None) -> Optional[Dict[str, Any]]:
    """Extract JSON-RPC response object from SSE `data:` frames."""
    last_dict: Optional[Dict[str, Any]] = None
    data_lines: List[str] = []

    def _flush_event() -> Optional[Dict[str, Any]]:
        nonlocal last_dict
        if not data_lines:
            return None
        joined = "\n".join(data_lines).strip()
        data_lines.clear()
        if not joined or joined == "[DONE]":
            return None
        try:
            obj = json.loads(joined)
        except json.JSONDecodeError:
            return None
        if isinstance(obj, dict):
            last_dict = obj
            if expected_id is not None and obj.get("id") == expected_id:
                return obj
        return None

    for line in raw_sse.splitlines():
        stripped = line.strip()
        if not stripped:
            hit = _flush_event()
            if hit is not None:
                return hit
            continue
        if stripped.startswith("data:"):
            data_lines.append(stripped[5:].strip())
    hit = _flush_event()
    return hit if hit is not None else last_dict


def _http_mcp_post(
    url: str,
    payload: Dict[str, Any],
    headers: Dict[str, str],
    timeout_s: float,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, str]]:
    """Perform HTTP POST for Streamable HTTP MCP. Returns `(json_rpc_msg, resp_headers_lower)`."""
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req_headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "application/json, text/event-stream",
        "User-Agent": "gemini-desktop-bridge/0.4",
    }
    req_headers.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=max(2.0, timeout_s), context=ctx) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            ctype = resp_headers.get("content-type", "").lower()
            raw_text = resp.read().decode("utf-8", errors="replace")
            if not raw_text.strip():
                return None, resp_headers
            if "text/event-stream" in ctype:
                return parse_sse_jsonrpc(raw_text, expected_id=payload.get("id")), resp_headers
            return json.loads(raw_text), resp_headers
    except urllib.error.HTTPError as exc:
        err_txt = ""
        try:
            err_txt = exc.read().decode("utf-8", errors="replace")[:400]
        except Exception:
            pass
        raise McpError(f"MCP HTTP {exc.code}: {err_txt or exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise McpError(f"MCP HTTP 网络错误: {exc.reason}") from exc


class _HttpConnection:
    """Streamable HTTP MCP client tracking `mcp-session-id` across calls."""

    def __init__(self, server_cfg: Dict[str, Any], bearer_token: str = ""):
        self.server_cfg = dict(server_cfg)
        self.bearer_token = bearer_token.strip()
        self._lock = threading.Lock()
        self._seq = 0
        self._initialized = False
        self._session_id = ""

    def _next_id(self) -> int:
        self._seq += 1
        return self._seq

    def _build_headers(self) -> Dict[str, str]:
        hdrs: Dict[str, str] = {}
        if self.bearer_token:
            hdrs["Authorization"] = f"Bearer {self.bearer_token}"
        if isinstance(self.server_cfg.get("headers"), dict):
            for k, v in self.server_cfg["headers"].items():
                hdrs[str(k)] = str(v)
        if self._session_id:
            hdrs["Mcp-Session-Id"] = self._session_id
        return hdrs

    def _ensure_initialized(self, timeout_s: float) -> None:
        if self._initialized:
            return
        url = self.server_cfg["url"]
        init_req = {
            "jsonrpc": "2.0",
            "id": self._next_id(),
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "gemini-desktop-bridge", "version": "0.4.0"},
            },
        }
        try:
            _, r_hdrs = _http_mcp_post(url, init_req, self._build_headers(), timeout_s)
            if r_hdrs.get("mcp-session-id"):
                self._session_id = r_hdrs["mcp-session-id"].strip()
        except Exception:
            # Stateless HTTP MCP endpoints may skip `initialize`; let actual RPC decide
            pass
        try:
            notif = {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}
            _http_mcp_post(url, notif, self._build_headers(), timeout_s)
        except Exception:
            pass
        self._initialized = True

    def request(self, method: str, params: Optional[Dict[str, Any]], timeout_s: float) -> Any:
        with self._lock:
            self._ensure_initialized(timeout_s)
            req_id = self._next_id()
            req: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
            if params is not None:
                req["params"] = params
            msg, r_hdrs = _http_mcp_post(self.server_cfg["url"], req, self._build_headers(), timeout_s)
            if r_hdrs.get("mcp-session-id"):
                self._session_id = r_hdrs["mcp-session-id"].strip()
            if not isinstance(msg, dict):
                raise McpError("MCP HTTP 服务未返回有效的 JSON-RPC 响应")
            if msg.get("error") is not None:
                raise McpError(f"MCP 错误: {json.dumps(msg['error'], ensure_ascii=False)}")
            return msg.get("result", {})

    def close(self) -> None:
        self._initialized = False
        self._session_id = ""


# ---------------------------------------------------------------------------
# Central MCP Manager
# ---------------------------------------------------------------------------


class McpManager:
    """Manages MCP server configs, secret vault, live connection pool, probing, and catalog export."""

    def __init__(
        self,
        cfg: Optional[Dict[str, Any]] = None,
        config_path: Optional[Path] = None,
        secret_dir: Optional[Path] = None,
        on_change: Optional[Callable[[], None]] = None,
        log_fn: Optional[Callable[[str], None]] = None,
    ):
        self._lock = threading.RLock()
        self.config_path = config_path
        default_dir = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
        self._secret_dir = secret_dir or (config_path.parent if config_path else default_dir)
        self._on_change = on_change
        self._log_fn = log_fn

        self.servers: Dict[str, Dict[str, Any]] = {}
        # Secrets structure: { server_id: { "bearer_token": "...", "env": {"API_KEY": "..."} } }
        self._secrets: Dict[str, Dict[str, Any]] = {}
        # Active pooled connections: { server_id: _StdioConnection | _HttpConnection }
        self._connections: Dict[str, Any] = {}
        # Probed runtime status: { server_id: { "status": "idle"|"ready"|"error", "tools": [...], "error": "", "latency_ms": 0, "checked_at": "" } }
        self._runtime_status: Dict[str, Dict[str, Any]] = {}

        self._load_secrets()
        if cfg:
            self.load_from_config_dict(cfg)

    def _emit_log(self, msg: str) -> None:
        if self._log_fn:
            try:
                self._log_fn(msg)
            except Exception:
                pass

    def _notify_change(self) -> None:
        if self._on_change:
            try:
                self._on_change()
            except Exception:
                pass

    def _secrets_path(self) -> Path:
        return self._secret_dir / MCP_SECRETS_FILE

    def _load_secrets(self) -> None:
        p = self._secrets_path()
        if p.is_file():
            try:
                raw = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                if isinstance(raw, dict):
                    self._secrets = raw
            except Exception:
                self._secrets = {}

    def _save_secrets(self) -> None:
        p = self._secrets_path()
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_name(p.name + f".tmp-{os.getpid()}")
            tmp.write_text(json.dumps(self._secrets, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp, p)
        except Exception:
            pass

    def load_from_config_dict(self, cfg: Dict[str, Any]) -> None:
        raw_map = cfg.get("mcp_servers")
        if not isinstance(raw_map, dict):
            return
        with self._lock:
            new_servers: Dict[str, Dict[str, Any]] = {}
            secrets_modified = False
            for sid, item in raw_map.items():
                if not isinstance(item, dict):
                    continue
                try:
                    norm = normalize_server_entry(str(sid), item)
                except McpError:
                    continue
                # Extract inline secret env keys if user manually pasted them into config.json
                if norm["transport"] == "stdio" and "env" in norm:
                    clean_env = {}
                    sec_keys = set(norm.get("secret_env_keys") or [])
                    for k, v in norm["env"].items():
                        if is_secret_env_name(k) and v:
                            self._secrets.setdefault(norm["id"], {}).setdefault("env", {})[k] = v
                            sec_keys.add(k)
                            secrets_modified = True
                        else:
                            clean_env[k] = v
                    if clean_env:
                        norm["env"] = clean_env
                    else:
                        norm.pop("env", None)
                    if sec_keys:
                        norm["secret_env_keys"] = sorted(sec_keys)
                if norm["transport"] == "http" and isinstance(item.get("bearer_token"), str) and item["bearer_token"].strip():
                    self._secrets.setdefault(norm["id"], {})["bearer_token"] = item["bearer_token"].strip()
                    norm["has_bearer_token"] = True
                    secrets_modified = True
                elif self._secrets.get(norm["id"], {}).get("bearer_token"):
                    norm["has_bearer_token"] = True
                new_servers[norm["id"]] = norm
                self._runtime_status.setdefault(
                    norm["id"],
                    {"status": "idle", "tools": [], "error": "", "latency_ms": 0, "checked_at": ""},
                )
            self.servers = new_servers
            if secrets_modified:
                self._save_secrets()

    def export_for_config(self) -> Dict[str, Dict[str, Any]]:
        """Export sanitized `mcp_servers` dict (without plaintext secrets) for `config.json`."""
        with self._lock:
            out: Dict[str, Dict[str, Any]] = {}
            for sid, srv in self.servers.items():
                copy_s = dict(srv)
                copy_s.pop("id", None)
                out[sid] = copy_s
            return out

    def save_to_config(self) -> None:
        if not self.config_path:
            return
        with self._lock:
            existing: Dict[str, Any] = {}
            if self.config_path.is_file():
                try:
                    existing = json.loads(self.config_path.read_text(encoding="utf-8", errors="replace"))
                except Exception:
                    existing = {}
            existing["mcp_servers"] = self.export_for_config()
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.config_path.with_name(self.config_path.name + f".tmp-{os.getpid()}")
            tmp.write_text(json.dumps(existing, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp, self.config_path)

    # ---- CRUD & Hot-Reload ----

    def get_server_with_secrets_for_edit(self, server_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            srv = self.servers.get(server_id)
            if not srv:
                return None
            out = dict(srv)
            sec = self._secrets.get(server_id) or {}
            if out["transport"] == "stdio":
                merged_env = dict(out.get("env") or {})
                merged_env.update(sec.get("env") or {})
                out["env"] = merged_env
            else:
                out["bearer_token"] = sec.get("bearer_token", "")
            return out

    def upsert_server(
        self,
        server_id: str,
        raw_input: Dict[str, Any],
        bearer_token: Optional[str] = None,
        persist: bool = True,
    ) -> Dict[str, Any]:
        norm = normalize_server_entry(server_id, raw_input)
        sid = norm["id"]

        with self._lock:
            # Close existing connection if any so updated settings apply immediately
            self._close_connection_locked(sid)

            sec_entry = dict(self._secrets.get(sid) or {})
            if norm["transport"] == "stdio":
                full_env = dict(norm.get("env") or {})
                pub_env: Dict[str, str] = {}
                sec_env: Dict[str, str] = {}
                for k, v in full_env.items():
                    if is_secret_env_name(k):
                        sec_env[k] = v
                    else:
                        pub_env[k] = v
                if pub_env:
                    norm["env"] = pub_env
                else:
                    norm.pop("env", None)
                if sec_env:
                    sec_entry["env"] = sec_env
                    norm["secret_env_keys"] = sorted(sec_env.keys())
                else:
                    sec_entry.pop("env", None)
                    norm.pop("secret_env_keys", None)
            else:
                if bearer_token is not None:
                    tok = bearer_token.strip()
                    if tok:
                        sec_entry["bearer_token"] = tok
                        norm["has_bearer_token"] = True
                    else:
                        sec_entry.pop("bearer_token", None)
                        norm.pop("has_bearer_token", None)
                elif sec_entry.get("bearer_token"):
                    norm["has_bearer_token"] = True

            if sec_entry:
                self._secrets[sid] = sec_entry
            else:
                self._secrets.pop(sid, None)

            self.servers[sid] = norm
            self._runtime_status[sid] = {
                "status": "idle" if norm["enabled"] else "disabled",
                "tools": [],
                "error": "",
                "latency_ms": 0,
                "checked_at": "",
            }
            if persist:
                self._save_secrets()
                self.save_to_config()

        self._notify_change()
        return norm

    def remove_server(self, server_id: str, persist: bool = True) -> bool:
        with self._lock:
            if server_id not in self.servers:
                return False
            self._close_connection_locked(server_id)
            self.servers.pop(server_id, None)
            self._secrets.pop(server_id, None)
            self._runtime_status.pop(server_id, None)
            if persist:
                self._save_secrets()
                self.save_to_config()
        self._notify_change()
        return True

    def set_enabled(self, server_id: str, enabled: Optional[bool] = None, persist: bool = True) -> bool:
        with self._lock:
            srv = self.servers.get(server_id)
            if not srv:
                return False
            new_val = (not srv.get("enabled", True)) if enabled is None else bool(enabled)
            srv["enabled"] = new_val
            if not new_val:
                self._close_connection_locked(server_id)
                if server_id in self._runtime_status:
                    self._runtime_status[server_id]["status"] = "disabled"
            else:
                if server_id in self._runtime_status and self._runtime_status[server_id]["status"] == "disabled":
                    self._runtime_status[server_id]["status"] = "idle"
            if persist:
                self.save_to_config()
        self._notify_change()
        return True

    def _close_connection_locked(self, server_id: str) -> None:
        conn = self._connections.pop(server_id, None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def close_all(self) -> None:
        with self._lock:
            conns = list(self._connections.values())
            self._connections.clear()
        for c in conns:
            try:
                c.close()
            except Exception:
                pass

    # ---- JSON Importer (Claude Desktop / Cursor mcpServers & bridge mcp_servers) ----

    def import_json_snippet(self, raw_json: str, persist: bool = True) -> Tuple[int, List[str]]:
        """Import servers from Claude/Cursor `mcpServers`, bridge `mcp_servers`, or server map JSON."""
        try:
            parsed = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise McpError(f"JSON 解析失败: {exc}") from exc

        if not isinstance(parsed, dict):
            raise McpError("导入内容必须是 JSON 对象")

        imported_ids: List[str] = []
        container = parsed.get("mcpServers") or parsed.get("mcp_servers") or parsed
        if not isinstance(container, dict):
            raise McpError("未找到有效的服务映射字典")
        if ("command" in container or "url" in container) and isinstance(container.get("id"), str):
            sid = container["id"].strip()
            self.upsert_server(sid, container, persist=False)
            imported_ids.append(sid)
        else:
            for sid, cfg_item in container.items():
                if not isinstance(cfg_item, dict) or (not cfg_item.get("command") and not cfg_item.get("url")):
                    continue
                tok = cfg_item.get("bearer_token") if isinstance(cfg_item.get("bearer_token"), str) else None
                self.upsert_server(str(sid), cfg_item, bearer_token=tok, persist=False)
                imported_ids.append(str(sid))

        if not imported_ids:
            raise McpError("JSON 中未识别到任何包含 command 或 url 的 MCP 服务定义")
        if persist:
            self._save_secrets()
            self.save_to_config()
        self._notify_change()
        return len(imported_ids), imported_ids

    # ---- Runtime Execution (list_tools / call_tool / probe) ----

    def _effective_env(self, server_id: str, srv: Dict[str, Any]) -> Dict[str, str]:
        env = dict(srv.get("env") or {})
        sec = (self._secrets.get(server_id) or {}).get("env") or {}
        env.update(sec)
        return env

    def _effective_bearer(self, server_id: str) -> str:
        return str((self._secrets.get(server_id) or {}).get("bearer_token") or "")

    def _invoke_rpc(
        self,
        server_id: str,
        method: str,
        params: Optional[Dict[str, Any]],
        timeout_s: Optional[float] = None,
    ) -> Any:
        with self._lock:
            srv = self.servers.get(server_id)
            if srv is None:
                raise McpError(f"未知的 MCP 服务: {server_id}")
            if not srv.get("enabled", True):
                raise McpError(f"MCP 服务 [{server_id}] 当前已禁用")
            srv_copy = dict(srv)
            eff_timeout = timeout_s if timeout_s is not None else max(2.0, srv_copy["timeout_ms"] / 1000.0)

            if srv_copy["transport"] == "http":
                conn = self._connections.get(server_id)
                if conn is None:
                    conn = _HttpConnection(srv_copy, bearer_token=self._effective_bearer(server_id))
                    self._connections[server_id] = conn
                ephemeral = False
            else:
                eff_env = self._effective_env(server_id, srv_copy)
                if srv_copy.get("keep_alive", True):
                    conn = self._connections.get(server_id)
                    if conn is None:
                        conn = _StdioConnection(srv_copy, eff_env)
                        self._connections[server_id] = conn
                    ephemeral = False
                else:
                    conn = _StdioConnection(srv_copy, eff_env)
                    ephemeral = True

        try:
            return conn.request(method, params, eff_timeout)
        finally:
            if ephemeral:
                conn.close()

    def probe_server(self, server_id: str, timeout_s: Optional[float] = None) -> Dict[str, Any]:
        """Connect, fetch `tools/list`, cache tool schemas, and update runtime status."""
        started = time.perf_counter()
        try:
            res = self._invoke_rpc(server_id, "tools/list", {}, timeout_s=timeout_s)
            ms = int((time.perf_counter() - started) * 1000)
            raw_tools = res.get("tools") if isinstance(res, dict) else []
            tools: List[Dict[str, Any]] = []
            for t in raw_tools or []:
                if isinstance(t, dict) and t.get("name"):
                    tools.append(
                        {
                            "name": str(t["name"]),
                            "description": str(t.get("description") or ""),
                            "inputSchema": t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else {},
                        }
                    )
            info = {
                "status": "ready",
                "tools": tools,
                "error": "",
                "latency_ms": ms,
                "checked_at": time.strftime("%H:%M:%S"),
            }
            with self._lock:
                self._runtime_status[server_id] = info
            self._notify_change()
            return {"ok": True, **info}
        except Exception as exc:
            ms = int((time.perf_counter() - started) * 1000)
            info = {
                "status": "error",
                "tools": [],
                "error": str(exc),
                "latency_ms": ms,
                "checked_at": time.strftime("%H:%M:%S"),
            }
            with self._lock:
                self._runtime_status[server_id] = info
            self._notify_change()
            return {"ok": False, **info}

    def list_tools(self, target_server: Optional[str] = None, timeout_s: float = 30.0) -> Dict[str, Any]:
        with self._lock:
            if target_server:
                if target_server not in self.servers:
                    raise McpError(f"unknown MCP server: {target_server}")
                names = [target_server]
            else:
                names = [sid for sid, s in sorted(self.servers.items()) if s.get("enabled", True)]

        out: Dict[str, Any] = {}
        for sid in names:
            probe = self.probe_server(sid, timeout_s=timeout_s)
            if not probe["ok"]:
                raise McpError(f"[{sid}] {probe['error']}")
            out[sid] = {"tools": probe["tools"]}
        return {"servers": out}

    def call_tool(
        self,
        server_id: str,
        tool_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        timeout_s: Optional[float] = None,
    ) -> Dict[str, Any]:
        return self._invoke_rpc(
            server_id,
            "tools/call",
            {"name": tool_name, "arguments": arguments or {}},
            timeout_s=timeout_s,
        )

    def get_server_approval_mode(self, server_id: str) -> str:
        with self._lock:
            srv = self.servers.get(server_id)
            return str(srv.get("approval", "trusted")) if srv else "ask"

    def snapshot(self) -> List[Dict[str, Any]]:
        with self._lock:
            out: List[Dict[str, Any]] = []
            for sid in sorted(self.servers.keys()):
                srv = dict(self.servers[sid])
                rt = dict(self._runtime_status.get(sid) or {"status": "idle", "tools": [], "error": "", "latency_ms": 0})
                conn = self._connections.get(sid)
                conn_alive = bool(conn.alive()) if (conn is not None and hasattr(conn, "alive")) else (conn is not None)
                out.append({"config": srv, "runtime": rt, "connected": conn_alive})
            return out

    def export_catalog_for_manifest(self) -> Dict[str, Any]:
        """Build lightweight MCP server & tool catalog to embed inside `.mcp/manifest.json`."""
        with self._lock:
            catalog: Dict[str, Any] = {}
            for sid, srv in sorted(self.servers.items()):
                if not srv.get("enabled", True):
                    continue
                rt = self._runtime_status.get(sid) or {}
                tools_summary = [
                    {
                        "name": t["name"],
                        "description": t.get("description", ""),
                        "inputSchema": t.get("inputSchema", {}),
                    }
                    for t in (rt.get("tools") or [])
                ]
                catalog[sid] = {
                    "transport": srv["transport"],
                    "description": srv.get("description", ""),
                    "approval": srv.get("approval", "trusted"),
                    "status": rt.get("status", "idle"),
                    "tools": tools_summary,
                }
            return catalog
