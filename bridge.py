#!/usr/bin/env python3
"""File side-channel executor ("mcp-over-files") for the Gemini desktop sandbox.

The Gemini cloud model cannot call local MCP/shell tools directly: the desktop
session returns empty for list_mcp_servers and command tools are gated by the
missing OS sandbox. But it CAN read and write files inside the per-chat
workspace:

    %USERPROFILE%\\.gemini\\tasks\\<account>\\c_<chatId>\\workspace

This bridge turns that workspace into a bidirectional message bus:

    .mcp/manifest.json      static tools/list table the model reads first
    .mcp/req/<id>.json      tools/call request  (written by the model)
    .mcp/res/<id>.json      tools/call response (written by this bridge)

The model writes a request packet, the bridge executes it locally (subject to
the configured approval policy) and writes the result packet back, then the
model reads it with its own file tools.

Usage:
    python bridge.py --once                  # process all pending requests once
    python bridge.py                         # watch loop
    python bridge.py --seed                  # (re)write .mcp manifest + protocol
    python bridge.py --test-workspace <dir>  # run against an arbitrary dir

Only the Python standard library is used on purpose: no third-party deps.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import audit_logger
import auto_reviewer
import mcp_manager
import mcp_stdio_client
import policy_engine
import workspace_resolver

BRIDGE_VERSION = "0.5.1"
APP_NAME = "gemini-desktop-bridge"
APP_TITLE = "Gemini Desktop Bridge"
DATA_DIR_NAME = ".gemini-desktop-bridge"
LEGACY_CONFIG_FILES = ("config.json", ".auto_review_secret.json", ".mcp_secrets.json")
REQ_REL = Path(".mcp") / "req"
RES_REL = Path(".mcp") / "res"
MANIFEST_REL = Path(".mcp") / "manifest.json"
PROTOCOL_REL = Path(".mcp") / "PROTOCOL.md"
PROCESSED_LOG = ".processed.log"
MAX_OUTPUT_CHARS = 100_000
DEFAULT_TIMEOUT_MS = 30_000

_QUIET = False


def get_app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def get_data_dir(override: Path | str | None = None) -> Path:
    """Return user data/config/log directory (`%USERPROFILE%\\.gemini-desktop-bridge`)."""
    if override:
        return Path(os.path.expandvars(str(override))).expanduser().resolve()
    env_dir = os.environ.get("GDB_DATA_DIR", "").strip()
    if env_dir:
        return Path(os.path.expandvars(env_dir)).expanduser().resolve()
    return (Path.home() / DATA_DIR_NAME).resolve()


def ensure_data_dir(
    data_dir: Path | str | None = None,
    migrate_from: Path | None = None,
    log_fn=None,
) -> Path:
    """Ensure user data directory exists and migrate legacy config/secret files once."""
    target = get_data_dir(data_dir)
    target.mkdir(parents=True, exist_ok=True)
    (target / "logs").mkdir(parents=True, exist_ok=True)

    src_dir = (migrate_from or get_app_dir()).resolve()
    if src_dir != target and src_dir.is_dir():
        for fname in LEGACY_CONFIG_FILES:
            src = src_dir / fname
            dst = target / fname
            if src.is_file() and not dst.exists():
                try:
                    shutil.copy2(src, dst)
                    if log_fn:
                        log_fn(f"[config] migrated legacy {fname} -> {dst}")
                except OSError:
                    pass
    return target


def log(msg: str) -> None:
    """Print a bridge log line to the console unless --quiet is set."""
    if not _QUIET:
        print(msg, flush=True)


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def truncate_text(text: str, max_chars: int = MAX_OUTPUT_CHARS) -> str:
    if text is None:
        return ""
    text = str(text)
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + "\n...[truncated %d chars]" % (len(text) - max_chars)


def read_json(path: Path):
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        return json.load(fh)


def write_json_atomic(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def file_fingerprint(path: Path):
    st = path.stat()
    return (st.st_size, st.st_mtime_ns)


def is_stable(path: Path, wait_s: float = 0.15) -> bool:
    try:
        first = file_fingerprint(path)
    except OSError:
        return False
    time.sleep(wait_s)
    try:
        return file_fingerprint(path) == first
    except OSError:
        return False


def _get_ws_resolver(cfg: dict) -> workspace_resolver.GeminiWorkspaceResolver:
    override = cfg.get("connected_folders_path") if isinstance(cfg, dict) else None
    if override:
        return workspace_resolver.GeminiWorkspaceResolver(Path(str(override)))
    return workspace_resolver.DEFAULT_RESOLVER


def resolve_allowed(path_value, workspace: Path, cfg: dict) -> Path:
    resolver = _get_ws_resolver(cfg)
    base_dir = resolver.default_exec_cwd(workspace)
    p = Path(str(path_value)).expanduser()
    if not p.is_absolute():
        p = base_dir / p
    p = p.resolve()
    roots = {str(workspace.resolve())}
    for cfg_dir in resolver.get_configured_folders(workspace):
        try:
            roots.add(str(Path(cfg_dir).expanduser().resolve()))
        except OSError:
            pass
    for extra in cfg.get("extra_roots", []):
        roots.add(str(Path(extra).expanduser().resolve()))
    for root in roots:
        if p == Path(root) or str(p).startswith(root + os.sep):
            return p
    raise ToolError("path outside allowed roots: %s" % p)


class ToolError(Exception):
    pass


def make_tools_table() -> list:
    return [
        {
            "name": "run_command",
            "description": (
                "Run a local shell command on the Windows host and return its "
                "stdout/stderr/exit code. Requires approval based on policy. "
                "Use sparingly; prefer file tools when possible."
            ),
            "input_schema": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "Command line to run."},
                    "cwd": {"type": "string", "description": "Working directory. Defaults to the chat workspace."},
                    "timeout_ms": {"type": "integer", "description": "Timeout in ms. Default 30000."},
                },
                "required": ["command"],
            },
        },
        {
            "name": "list_dir",
            "description": "List entries of a directory inside an allowed root.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Absolute path or path relative to the workspace."},
                    "max_entries": {"type": "integer", "description": "Max entries. Default 200."},
                },
                "required": ["path"],
            },
        },
        {
            "name": "read_file",
            "description": "Read a UTF-8 text file inside an allowed root.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Absolute path or path relative to the workspace."},
                    "max_chars": {"type": "integer", "description": "Max chars to return. Default 50000."},
                },
                "required": ["path"],
            },
        },
        {
            "name": "echo",
            "description": "Connectivity test: return the text back unchanged.",
            "input_schema": {
                "type": "object",
                "properties": {"text": {"type": "string"}},
                "required": ["text"],
            },
        },
        {
            "name": "mcp_list",
            "description": "List configured stdio MCP servers and discover their tools.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "server": {"type": "string", "description": "Optional server name; omit to list all."},
                    "timeout_ms": {"type": "integer", "description": "Timeout in ms. Default 30000."},
                },
            },
        },
        {
            "name": "mcp_call",
            "description": "Call a tool on a configured stdio MCP server.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "server": {"type": "string", "description": "Server name from config.json mcp_servers."},
                    "name": {"type": "string", "description": "Tool name exposed by the MCP server."},
                    "arguments": {"type": "object", "description": "Tool arguments."},
                    "timeout_ms": {"type": "integer", "description": "Timeout in ms. Default 30000."},
                },
                "required": ["server", "name"],
            },
        },
    ]


def request_schema() -> dict:
    return {
        "type": "object",
        "properties": {
            "id": {
                "type": "string",
                "description": "Unique request id. Must match the file name without .json.",
            },
            "tool": {"type": "string", "description": "Tool name from manifest.json"},
            "params": {"type": "object", "description": "Tool arguments"},
        },
        "required": ["id", "tool", "params"],
    }


def response_schema() -> dict:
    return {
        "type": "object",
        "properties": {
            "schema": {"type": "string", "const": "result.v1"},
            "id": {"type": "string"},
            "tool": {"type": "string"},
            "ok": {"type": "boolean"},
            "error": {"type": ["string", "null"]},
            "result": {"type": "object"},
            "elapsed_ms": {"type": "number"},
            "finished_at": {"type": "string"},
        },
    }


def seed_mcp(workspace: Path, force: bool = False, mcp_catalog: dict | None = None) -> bool:
    """Write .mcp/manifest.json and .mcp/PROTOCOL.md into the workspace."""
    root = workspace / ".mcp"
    root.mkdir(parents=True, exist_ok=True)
    manifest = root / "manifest.json"
    protocol = root / "PROTOCOL.md"
    changed = False

    if force or not manifest.exists():
        manifest_obj = {
            "protocol": "mcp-over-files",
            "version": BRIDGE_VERSION,
            "request_schema": request_schema(),
            "response_schema": response_schema(),
            "tools": make_tools_table(),
            "request_dir": ".mcp/req",
            "response_dir": ".mcp/res",
            "note": "Read .mcp/PROTOCOL.md before calling any tool.",
        }
        if mcp_catalog is not None:
            manifest_obj["mcp_catalog"] = mcp_catalog
        write_json_atomic(manifest, manifest_obj)
        changed = True

    if force or not protocol.exists():
        protocol.write_text(
            PROTOCOL_TEMPLATE,
            encoding="utf-8",
        )
        changed = True

    (root / "req").mkdir(parents=True, exist_ok=True)
    (root / "res").mkdir(parents=True, exist_ok=True)
    return changed


PROTOCOL_TEMPLATE = """# MCP over files, protocol v1

You are using a local executor through the chat workspace. You do NOT have
direct local MCP or shell tools. Instead you exchange JSON packets through two
folders inside this workspace. You already have file tools (write/read/list),
so the only thing you add is the packet discipline.

## Rule 1: always read the manifest first
Open .mcp/manifest.json. It lists every tool, its parameters and their JSON
schema. Never invent tool names or parameters.

## Rule 2: calling a tool
Write a request packet to .mcp/req/<id>.json with EXACTLY this shape:

    {
      "id": "<same as the file name, without .json>",
      "tool": "<tool name from manifest>",
      "params": { ...tool arguments from the schema... }
    }

Make <id> unique per call, for example task-YYYYMMDDHHMMSS-<short random>.

## Rule 3: reading the result
After writing the request, immediately read .mcp/res/<id>.json. If it does not
exist yet, list .mcp/res and retry a few times over short intervals. The
executor normally answers in under a second when the request is approved.

Results look like:

    {
      "schema": "result.v1",
      "id": "<same id>",
      "tool": "<tool name>",
      "ok": true,
      "error": null,
      "result": { ...tool-specific output... },
      "elapsed_ms": 123,
      "finished_at": "2026-..."
    }

If a call needs approval (policy "ask"), the executor may delay writing the
result until a human approves it. Keep reading; do NOT fabricate results.

## Rule 4: errors
If the result has ok:false, read "error" and do not silently retry the same
call forever. Adjust parameters or stop and ask the user.

## Rule 5: command safety
run_command executes on the user's machine. Only request commands that are
necessary, are clearly reversible, and that the user would plausibly approve.
Never exfiltrate secrets or mutate data outside the authorized scope.
"""


def tool_run_command(workspace: Path, params: dict, cfg: dict | None = None) -> dict:
    command = params.get("command")
    if not isinstance(command, str) or not command.strip():
        raise ToolError("run_command requires a non-empty 'command' string")
    resolver = _get_ws_resolver(cfg or {})
    default_base = resolver.default_exec_cwd(workspace)
    cwd = str(default_base)
    if params.get("cwd"):
        cwd_p = Path(str(params["cwd"])).expanduser()
        if not cwd_p.is_absolute():
            cwd_p = default_base / cwd_p
        cwd_p = cwd_p.resolve()
        if not cwd_p.is_dir():
            raise ToolError("cwd does not exist: %s" % cwd_p)
        cwd = str(cwd_p)

    try:
        timeout_ms = int(params.get("timeout_ms", DEFAULT_TIMEOUT_MS))
    except (TypeError, ValueError):
        timeout_ms = DEFAULT_TIMEOUT_MS
    timeout_s = max(0.001, timeout_ms / 1000.0)

    started = time.perf_counter()
    timed_out = False
    exit_code = -1
    stdout = ""
    stderr = ""
    run_kwargs = {}
    if os.name == "nt":
        run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        cp = subprocess.run(
            command,
            shell=True,
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            **run_kwargs,
        )
        exit_code = cp.returncode
        stdout = cp.stdout or ""
        stderr = cp.stderr or ""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        stdout = exc.stdout or "" if isinstance(exc.stdout, str) else ""
        stderr = (exc.stderr or "") if isinstance(exc.stderr, str) else ""

    elapsed_ms = int((time.perf_counter() - started) * 1000)
    return {
        "command": command,
        "cwd": cwd,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "stdout": truncate_text(stdout),
        "stderr": truncate_text(stderr),
        "elapsed_ms": elapsed_ms,
    }


def tool_echo(params: dict) -> dict:
    return {"text": str(params.get("text", ""))}


def tool_list_dir(workspace: Path, params: dict, cfg: dict) -> dict:
    path = resolve_allowed(params["path"], workspace, cfg)
    if not path.is_dir():
        raise ToolError("not a directory: %s" % path)
    try:
        max_entries = int(params.get("max_entries", 200))
    except (TypeError, ValueError):
        max_entries = 200
    entries = []
    for child in sorted(path.iterdir()):
        try:
            is_dir = child.is_dir()
            size = child.stat().st_size if not is_dir else None
        except OSError:
            is_dir = False
            size = None
        entries.append({"name": child.name, "type": "dir" if is_dir else "file", "size": size})
        if len(entries) >= max_entries:
            break
    return {"path": str(path), "count": len(entries), "entries": entries}


def tool_read_file(workspace: Path, params: dict, cfg: dict) -> dict:
    path = resolve_allowed(params["path"], workspace, cfg)
    if not path.is_file():
        raise ToolError("not a file: %s" % path)
    try:
        max_chars = int(params.get("max_chars", 50_000))
    except (TypeError, ValueError):
        max_chars = 50_000
    text = path.read_text(encoding="utf-8", errors="replace")
    return {"path": str(path), "chars": len(text), "content": truncate_text(text, max_chars)}


def _resolve_timeout_s(params: dict) -> float:
    try:
        timeout_ms = int(params.get("timeout_ms", DEFAULT_TIMEOUT_MS))
    except (TypeError, ValueError):
        timeout_ms = DEFAULT_TIMEOUT_MS
    return max(1.0, timeout_ms / 1000.0)


def tool_mcp_list(params: dict, cfg: dict, mcp_mgr: mcp_manager.McpManager | None = None) -> dict:
    target = params.get("server")
    timeout_s = _resolve_timeout_s(params)
    owns_mgr = mcp_mgr is None
    mgr = mcp_mgr or mcp_manager.McpManager(cfg)
    try:
        return mgr.list_tools(str(target) if target else None, timeout_s=timeout_s)
    finally:
        if owns_mgr:
            mgr.close_all()


def tool_mcp_call(params: dict, cfg: dict, mcp_mgr: mcp_manager.McpManager | None = None) -> dict:
    server_name = params.get("server")
    tool_name = params.get("name")
    if not isinstance(server_name, str) or not server_name:
        raise ToolError("mcp_call requires non-empty 'server'")
    if not isinstance(tool_name, str) or not tool_name:
        raise ToolError("mcp_call requires non-empty 'name'")
    args = params.get("arguments") or {}
    if not isinstance(args, dict):
        raise ToolError("mcp_call 'arguments' must be an object")
    timeout_s = _resolve_timeout_s(params)
    owns_mgr = mcp_mgr is None
    mgr = mcp_mgr or mcp_manager.McpManager(cfg)
    try:
        res = mgr.call_tool(server_name, tool_name, args, timeout_s=timeout_s)
        return {"server": server_name, "name": tool_name, "response": res}
    finally:
        if owns_mgr:
            mgr.close_all()


def dispatch(
    workspace: Path,
    req: dict,
    cfg: dict,
    approver,
    mcp_mgr: mcp_manager.McpManager | None = None,
) -> dict:
    started = time.perf_counter()
    tool = req.get("tool")
    params = req.get("params") or {}
    tools = {t["name"]: t for t in make_tools_table()}
    if tool not in tools:
        raise ToolError("unknown tool: %s" % tool)

    log("[bridge] request id=%s tool=%s" % (req.get("id") or "?", tool))

    if tool == "run_command":
        command = str(params.get("command", ""))
        if hasattr(approver, "approve_with_detail"):
            verdict = approver.approve_with_detail(workspace, tool, command, params=params, source="mcp")
            approved = verdict.approved
            deny_stage = verdict.stage
            deny_reason = verdict.reason
        else:
            approved = approver.approve(workspace, tool, command, params)
            deny_stage = "policy"
            deny_reason = "command not approved by policy"
        if not approved:
            log(
                "[bridge] denied id=%s stage=%s reason=%s command=%s"
                % (req.get("id") or "?", deny_stage, deny_reason, command)
            )
            return {
                "ok": False,
                "error": "command not approved by policy [%s]: %s" % (deny_stage, deny_reason),
                "result": {"command": command, "stage": deny_stage, "reason": deny_reason},
                "elapsed_ms": int((time.perf_counter() - started) * 1000),
                "finished_at": now_iso(),
            }
        log(
            "[bridge] exec id=%s tool=run_command cwd=%s command=%s"
            % (req.get("id") or "?", params.get("cwd") or "<workspace>", command)
        )
        result = tool_run_command(workspace, params, cfg=cfg)
    elif tool == "echo":
        result = tool_echo(params)
    elif tool == "list_dir":
        result = tool_list_dir(workspace, params, cfg)
    elif tool == "read_file":
        result = tool_read_file(workspace, params, cfg)
    elif tool == "mcp_list":
        result = tool_mcp_list(params, cfg, mcp_mgr=mcp_mgr)
    elif tool == "mcp_call":
        srv_name = str(params.get("server") or "")
        t_name = str(params.get("name") or "")
        approval_mode = (
            mcp_mgr.get_server_approval_mode(srv_name)
            if mcp_mgr is not None
            else str(((cfg.get("mcp_servers") or {}).get(srv_name) or {}).get("approval", "ask"))
        )
        if approval_mode == "ask" and hasattr(approver, "approve_with_detail"):
            args_compact = json.dumps(params.get("arguments") or {}, ensure_ascii=False)
            target_cmd = f"mcp:{srv_name}/{t_name} {args_compact}"
            verdict = approver.approve_with_detail(workspace, "mcp_call", target_cmd, params=params, source="mcp")
            if not verdict.approved:
                log("[bridge] denied mcp_call id=%s stage=%s target=%s" % (req.get("id") or "?", verdict.stage, target_cmd))
                return {
                    "ok": False,
                    "error": "mcp_call not approved by policy [%s]: %s" % (verdict.stage, verdict.reason),
                    "result": {"server": srv_name, "name": t_name, "stage": verdict.stage, "reason": verdict.reason},
                    "elapsed_ms": int((time.perf_counter() - started) * 1000),
                    "finished_at": now_iso(),
                }
        result = tool_mcp_call(params, cfg, mcp_mgr=mcp_mgr)
    else:
        raise ToolError("unknown tool: %s" % tool)

    return {
        "ok": True,
        "error": None,
        "result": result,
        "elapsed_ms": int((time.perf_counter() - started) * 1000),
        "finished_at": now_iso(),
    }


def _log_result(req_id: str, payload: dict) -> None:
    extra = ""
    result = payload.get("result")
    if payload.get("ok") and isinstance(result, dict) and "exit_code" in result:
        extra = " exit=%s" % result["exit_code"]
    elif not payload.get("ok"):
        extra = " error=%s" % (payload.get("error") or "?")
    log(
        "[bridge] done id=%s tool=%s ok=%s elapsed=%sms%s"
        % (req_id, payload.get("tool"), payload.get("ok"), payload.get("elapsed_ms", 0), extra)
    )


class Approver(policy_engine.PolicyEngine):
    """Backward-compatible wrapper around PolicyEngine + AutoReviewer."""

    def __init__(
        self,
        cfg: dict,
        config_path: Path | None = None,
        interactive_cli_fallback: bool = True,
        audit_log: audit_logger.AuditLogger | None = None,
    ):
        data_dir = config_path.parent if config_path else get_data_dir()
        reviewer = auto_reviewer.AutoReviewer(
            cfg.get("auto_review") if isinstance(cfg.get("auto_review"), dict) else None,
            secret_dir=data_dir,
        )
        super().__init__(
            cfg,
            config_path=config_path,
            auto_reviewer=reviewer,
            interactive_cli_fallback=interactive_cli_fallback,
            log_fn=log,
            audit_logger=audit_log,
        )


def read_processed_log(workspace: Path) -> set:
    log = workspace / RES_REL / PROCESSED_LOG
    if not log.exists():
        return set()
    return {line.strip() for line in log.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()}


def claim_processed(workspace: Path, req_id: str, working: set) -> None:
    working.add(req_id)
    log = workspace / RES_REL / PROCESSED_LOG
    with log.open("a", encoding="utf-8") as fh:
        fh.write(req_id + "\n")


def _record_mcp_bus_audit(
    audit_log: audit_logger.AuditLogger | None,
    workspace: Path,
    req_id: str,
    req: dict | None,
    payload: dict,
    approver: Any = None,
) -> None:
    if audit_log is None:
        return
    tool = (req.get("tool") if isinstance(req, dict) else None) or payload.get("tool") or ""
    if tool == "run_command":
        return
    params = req.get("params") if isinstance(req, dict) and isinstance(req.get("params"), dict) else {}
    sess_id, _ = workspace_resolver.extract_session_info(workspace)
    resolver = getattr(approver, "ws_resolver", workspace_resolver.DEFAULT_RESOLVER)
    disp_ws = resolver.format_display_workspace(workspace) if hasattr(resolver, "format_display_workspace") else str(workspace)
    server = str(params.get("server") or "")
    mcp_tool = str(params.get("name") or "") if tool == "mcp_call" else tool
    arguments = params.get("arguments") if tool == "mcp_call" else params
    stage = "trusted"
    res_obj = payload.get("result")
    if isinstance(res_obj, dict) and res_obj.get("stage"):
        stage = str(res_obj.get("stage"))
    elif not payload.get("ok"):
        stage = "error"
    audit_log.log_mcp(
        session_id=sess_id,
        workspace=disp_ws,
        request_id=req_id,
        tool=str(tool),
        server=server,
        mcp_tool=mcp_tool,
        arguments=arguments,
        ok=bool(payload.get("ok")),
        stage=stage,
        elapsed_ms=int(payload.get("elapsed_ms") or 0),
        error=payload.get("error"),
        result=res_obj,
        source="bus",
    )


def process_request(
    workspace: Path,
    req_path: Path,
    cfg: dict,
    approver: Approver,
    mcp_mgr: mcp_manager.McpManager | None = None,
    audit_log: audit_logger.AuditLogger | None = None,
) -> None:
    req_id = req_path.stem
    req = None
    started = time.perf_counter()
    try:
        req = read_json(req_path)
        if not isinstance(req, dict):
            raise ToolError("request must be a JSON object")
        if req.get("id") != req_id:
            raise ToolError("request id (%s) does not match file name (%s)" % (req.get("id"), req_id))
        for key in ("id", "tool", "params"):
            if key not in req:
                raise ToolError("missing required field: %s" % key)
        payload = dispatch(workspace, req, cfg, approver, mcp_mgr=mcp_mgr)
        payload.update({"schema": "result.v1", "id": req_id, "tool": req.get("tool")})
    except Exception as exc:  # noqa: BLE001 - surface any parse/exec error to the model
        payload = {
            "schema": "result.v1",
            "id": req_id,
            "tool": req.get("tool") if isinstance(req, dict) else None,
            "ok": False,
            "error": "%s: %s" % (type(exc).__name__, exc),
            "result": None,
            "elapsed_ms": int((time.perf_counter() - started) * 1000),
            "finished_at": now_iso(),
        }
    write_json_atomic(workspace / RES_REL / (req_id + ".json"), payload)
    _log_result(req_id, payload)
    eff_audit = audit_log if audit_log is not None else getattr(approver, "audit_logger", None)
    _record_mcp_bus_audit(eff_audit, workspace, req_id, req, payload, approver=approver)


def process_workspace(
    workspace: Path,
    cfg: dict,
    approver: Approver,
    working: set,
    async_dispatch: bool = False,
    working_lock: threading.Lock | None = None,
    mcp_mgr: mcp_manager.McpManager | None = None,
    audit_log: audit_logger.AuditLogger | None = None,
) -> int:
    ensure_mcp_dirs(workspace)
    req_dir = workspace / REQ_REL
    lock = working_lock or threading.Lock()
    with lock:
        processed_log = read_processed_log(workspace)
    handled = 0
    for req_path in sorted(req_dir.glob("*.json")):
        req_id = req_path.stem
        with lock:
            if req_id in working or req_id in processed_log:
                continue
        if not is_stable(req_path):
            continue
        with lock:
            if req_id in working:
                continue
            claim_processed(workspace, req_id, working)
        if async_dispatch:
            threading.Thread(
                target=process_request,
                args=(workspace, req_path, cfg, approver, mcp_mgr, audit_log),
                daemon=True,
            ).start()
        else:
            process_request(workspace, req_path, cfg, approver, mcp_mgr=mcp_mgr, audit_log=audit_log)
        handled += 1
    return handled


def ensure_mcp_dirs(workspace: Path) -> None:
    (workspace / REQ_REL).mkdir(parents=True, exist_ok=True)
    (workspace / RES_REL).mkdir(parents=True, exist_ok=True)


def _natural_sort_key(text: str):
    return [int(part) if part.isdigit() else part.lower() for part in re.split(r"(\d+)", str(text))]


def discover_workspaces(tasks_root: Path, accounts: Optional[list] = None, test_workspace=None):
    if test_workspace:
        yield Path(os.path.expandvars(str(test_workspace))).expanduser().resolve()
        return
    resolved_root = Path(os.path.expandvars(str(tasks_root))).expanduser()
    if not resolved_root.is_dir():
        return

    use_all = (not accounts) or any(str(a).strip().lower() in ("*", "all") for a in accounts)
    if use_all:
        try:
            acct_dirs = [
                p for p in resolved_root.iterdir()
                if p.is_dir() and not p.name.startswith(".")
            ]
        except OSError:
            acct_dirs = []
        acct_dirs.sort(key=lambda p: _natural_sort_key(p.name))
    else:
        acct_dirs = []
        seen = set()
        for account in accounts:
            name = str(account).strip()
            if not name or name in seen:
                continue
            seen.add(name)
            p = resolved_root / name
            if p.is_dir():
                acct_dirs.append(p)

    for acct_dir in acct_dirs:
        for chat_dir in sorted(acct_dir.glob("c_*"), key=lambda p: p.name):
            ws = chat_dir / "workspace"
            if ws.is_dir():
                yield ws


def load_config(config_path: Path) -> dict:
    if config_path and config_path.is_file():
        with config_path.open("r", encoding="utf-8", errors="replace") as fh:
            return json.load(fh)
    return {}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Gemini Desktop Bridge (.mcp file side-channel executor)")
    p.add_argument("--tasks-root", default=str(Path.home() / ".gemini" / "tasks"))
    p.add_argument("--account", action="append", default=[], help="account dir under tasks-root (repeatable)")
    p.add_argument("--interval", type=float, default=1.0, help="watch interval seconds")
    p.add_argument("--once", action="store_true", help="process pending requests once and exit")
    p.add_argument("--seed", action="store_true", help="(re)write .mcp manifest + PROTOCOL into workspaces")
    p.add_argument("--no-watch-seed", action="store_true", help="do not auto-seed newly found workspaces while watching")
    p.add_argument("--policy", choices=["ask", "allow_all", "deny_all", "allowlist"], default=None)
    p.add_argument("--allow-command", action="append", default=[])
    p.add_argument("--extra-root", action="append", default=[])
    p.add_argument("--config", default="")
    p.add_argument("--test-workspace", default="", help="process this single dir instead of discovery")
    p.add_argument("--quiet", action="store_true")
    return p


def main() -> int:
    global _QUIET
    args = build_parser().parse_args()
    _QUIET = args.quiet
    if args.config:
        config_path = Path(args.config).expanduser().resolve()
        data_dir = config_path.parent
        data_dir.mkdir(parents=True, exist_ok=True)
    else:
        data_dir = ensure_data_dir(log_fn=log)
        config_path = data_dir / "config.json"
    cfg = load_config(config_path)

    defaults = {
        "tasks_root": args.tasks_root,
        "accounts": ["*"],
        "policy": "ask",
        "allowlist": [],
        "extra_roots": [],
    }
    merged = {**defaults, **cfg}

    if args.policy:
        merged["policy"] = args.policy
    if args.allow_command:
        merged["allowlist"] = list(args.allow_command) + list(merged.get("allowlist", []))
    if args.extra_root:
        merged["extra_roots"] = list(args.extra_root) + list(merged.get("extra_roots", []))
    if args.account:
        merged["accounts"] = list(args.account)
    if args.test_workspace:
        merged["tasks_root"] = args.tasks_root  # discovery skipped anyway

    has_tty = bool(sys.stdin is not None and hasattr(sys.stdin, "isatty") and sys.stdin.isatty())
    audit_log = audit_logger.AuditLogger(
        data_dir=data_dir,
        retention_days=merged.get("audit_retention_days", audit_logger.DEFAULT_RETENTION_DAYS),
        log_fn=log,
    )
    approver = Approver(merged, config_path=config_path, interactive_cli_fallback=has_tty, audit_log=audit_log)
    watch_seed = not args.no_watch_seed
    test_ws = args.test_workspace or None

    if args.seed:
        found = list(discover_workspaces(Path(merged["tasks_root"]), merged["accounts"], test_ws))
        if not found:
            print("[bridge] no workspaces found to seed")
            return 1
        for ws in found:
            seed_mcp(ws, force=True)
            if not args.quiet:
                print("[bridge] seeded %s" % ws)
        if args.once:
            return 0

    def scan_pass() -> int:
        total = 0
        for ws in discover_workspaces(Path(merged["tasks_root"]), merged["accounts"], test_ws):
            if watch_seed:
                seed_mcp(ws, force=False)
            handled = process_workspace(ws, merged, approver, _working)
            total += handled
        return total

    if not args.quiet:
        print("[bridge] version %s policy=%s test_workspace=%r" % (BRIDGE_VERSION, merged["policy"], test_ws))
        print("[bridge] tasks_root=%s accounts=%s" % (merged["tasks_root"], merged["accounts"]))
    _working = set()
    if args.once:
        handled = scan_pass()
        if not args.quiet:
            print("[bridge] handled %d request(s)" % handled)
        return 0

    while True:
        handled = scan_pass()
        if handled and not args.quiet:
            print("[bridge] handled %d request(s)" % handled)
        time.sleep(max(0.2, args.interval))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[bridge] stopped")
        sys.exit(0)
