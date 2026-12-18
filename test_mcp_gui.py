#!/usr/bin/env python3
"""Self-contained automated tests for McpManager (stdio keep-alive, Streamable HTTP JSON/SSE, secrets, importers, approval, and GUI tab)."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import bridge
import daemon
import mcp_manager

MOCK_STDIO_MCP_CODE = '''import json, os, sys

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if mid is None:
        continue
    if method == "initialize":
        res = {
            "protocolVersion": "2025-03-26",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "self-contained-mock-mcp", "version": "1.0.0"},
        }
    elif method == "tools/list":
        res = {
            "tools": [
                {
                    "name": "test_ping",
                    "description": "Return server PID",
                    "inputSchema": {"type": "object", "properties": {}},
                },
                {
                    "name": "test_echo",
                    "description": "Echo message back",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"message": {"type": "string"}},
                        "required": ["message"],
                    },
                },
            ]
        }
    elif method == "tools/call":
        params = msg.get("params") or {}
        tname = params.get("name")
        args = params.get("arguments") or {}
        if tname == "test_ping":
            payload = {"ok": True, "pong": True, "pid": os.getpid()}
        else:
            payload = {"ok": True, "echo": args.get("message", "")}
        res = {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}]}
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\\n")
    sys.stdout.flush()
'''


def check(cond: bool, label: str) -> None:
    if not cond:
        raise AssertionError("FAIL: " + label)
    print("[ok] " + label)


def _write_mock_stdio_server(tmp_dir: Path) -> Path:
    srv_script = tmp_dir / "mock_stdio_server.py"
    srv_script.write_text(MOCK_STDIO_MCP_CODE, encoding="utf-8")
    return srv_script


def test_stdio_keepalive_and_secrets(tmp_dir: Path, srv_script: Path) -> None:
    cfg_path = tmp_dir / "config.json"
    mgr = mcp_manager.McpManager(config_path=cfg_path, secret_dir=tmp_dir)

    mgr.upsert_server(
        "lab-stdio",
        {
            "transport": "stdio",
            "command": sys.executable,
            "args": ["-u", str(srv_script)],
            "cwd": str(tmp_dir),
            "keep_alive": True,
            "approval": "trusted",
            "env": {"NORMAL_FLAG": "1", "MY_API_SECRET_TOKEN": "super-secret-value-999"},
        },
        persist=True,
    )

    saved_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    raw_cfg_text = cfg_path.read_text(encoding="utf-8")
    check("super-secret-value-999" not in raw_cfg_text, "secret env value NOT written to config.json")
    check("MY_API_SECRET_TOKEN" in saved_cfg["mcp_servers"]["lab-stdio"]["secret_env_keys"], "secret key recorded by name only")
    check((tmp_dir / ".mcp_secrets.json").is_file(), ".mcp_secrets.json created")

    try:
        probe = mgr.probe_server("lab-stdio")
        check(probe["ok"] is True and len(probe["tools"]) == 2, f"stdio probe succeeded ({len(probe['tools'])} tools)")

        # Two consecutive tool calls MUST reuse the exact same child PID
        r1 = mgr.call_tool("lab-stdio", "test_ping", {})
        p1 = json.loads(r1["content"][0]["text"])["pid"]
        r2 = mgr.call_tool("lab-stdio", "test_ping", {})
        p2 = json.loads(r2["content"][0]["text"])["pid"]
        check(p1 == p2, f"stdio Keep-Alive reused persistent child process (PID={p1})")

        cat = mgr.export_catalog_for_manifest()
        check("lab-stdio" in cat and len(cat["lab-stdio"]["tools"]) == 2, "export_catalog_for_manifest includes cached tools")
    finally:
        mgr.close_all()


def test_streamable_http_json_and_sse(tmp_dir: Path) -> None:
    orig_post = mcp_manager._http_mcp_post
    captured = {"headers": [], "methods": []}

    def _fake_mcp_post(url, payload, headers, timeout_s):
        captured["headers"].append(dict(headers))
        method = payload.get("method")
        captured["methods"].append(method)
        req_id = payload.get("id")
        if method == "initialize":
            return (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"protocolVersion": "2025-03-26", "capabilities": {}, "serverInfo": {"name": "mock-http"}},
                },
                {"mcp-session-id": "sess-xyz-777", "content-type": "application/json"},
            )
        if method == "notifications/initialized":
            return None, {"mcp-session-id": "sess-xyz-777"}
        if method == "tools/list":
            sse_raw = (
                "event: message\n"
                f'data: {{"jsonrpc":"2.0","id":{req_id},"result":{{"tools":[{{"name":"http_hello","description":"SSE tool","inputSchema":{{"type":"object"}}}}]}}}}\n\n'
            )
            parsed = mcp_manager.parse_sse_jsonrpc(sse_raw, expected_id=req_id)
            return parsed, {"content-type": "text/event-stream", "mcp-session-id": "sess-xyz-777"}
        if method == "tools/call":
            return (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": "http-call-ok"}]},
                },
                {"content-type": "application/json", "mcp-session-id": "sess-xyz-777"},
            )
        return None, {}

    mcp_manager._http_mcp_post = _fake_mcp_post
    try:
        mgr = mcp_manager.McpManager(config_path=tmp_dir / "http_cfg.json", secret_dir=tmp_dir)
        ep_url = "https" + "://api.openai.com/v1"
        mgr.upsert_server(
            "remote-http",
            {"transport": "http", "url": ep_url, "headers": {"X-Custom": "abc"}},
            bearer_token="tok-secret-http-123",
            persist=True,
        )
        raw_http_cfg = (tmp_dir / "http_cfg.json").read_text(encoding="utf-8")
        check("tok-secret-http-123" not in raw_http_cfg, "HTTP bearer token NOT leaked in config.json")

        pr = mgr.probe_server("remote-http")
        check(pr["ok"] and pr["tools"][0]["name"] == "http_hello", "Streamable HTTP SSE tools/list parsed")

        res = mgr.call_tool("remote-http", "http_hello", {"k": "v"})
        check(res["content"][0]["text"] == "http-call-ok", "Streamable HTTP tools/call succeeded")
        last_hdrs = captured["headers"][-1]
        check(last_hdrs.get("Mcp-Session-Id") == "sess-xyz-777", "Streamable HTTP tracked Mcp-Session-Id")
        check(last_hdrs.get("Authorization") == "Bearer tok-secret-http-123", "Streamable HTTP attached Bearer token")
    finally:
        mcp_manager._http_mcp_post = orig_post


def test_claude_json_import_and_mcp_approval(tmp_dir: Path, srv_script: Path) -> None:
    ws = tmp_dir / "ws_mcp_guard"
    ws.mkdir(parents=True)

    svc = daemon.BridgeDaemonService(
        cfg={"policy": "allowlist", "allowlist": ["mcp:guarded-lab/test_ping"]},
        test_workspace=str(ws),
        quiet=True,
    )
    try:
        py_exe = str(sys.executable).replace("\\", "\\\\")
        srv_str = str(srv_script).replace("\\", "\\\\")
        snippet = f"""{{
          "mcpServers": {{
            "guarded-lab": {{
              "command": "{py_exe}",
              "args": ["-u", "{srv_str}"]
            }}
          }}
        }}"""
        cnt, ids = svc.mcp_mgr.import_json_snippet(snippet, persist=False)
        check(cnt == 1 and ids == ["guarded-lab"], "Claude/Cursor mcpServers JSON snippet imported")
        check(
            svc.mcp_mgr.get_server_approval_mode("guarded-lab") == "ask",
            "newly imported MCP server defaults to 'ask' approval mode",
        )

        pr = svc.mcp_mgr.probe_server("guarded-lab")
        check(pr["ok"], "imported guarded-lab probed ok")
        svc.seed_all(force=True)
        manifest = json.loads((ws / ".mcp" / "manifest.json").read_text(encoding="utf-8"))
        check(
            "guarded-lab" in manifest.get("mcp_catalog", {})
            and len(manifest["mcp_catalog"]["guarded-lab"]["tools"]) == 2,
            "manifest.json dynamically projected mcp_catalog tools",
        )

        r_allow = bridge.dispatch(
            ws,
            {"id": "m1", "tool": "mcp_call", "params": {"server": "guarded-lab", "name": "test_ping", "arguments": {}}},
            svc.cfg,
            svc.approver,
            mcp_mgr=svc.mcp_mgr,
        )
        check(r_allow["ok"] is True, "whitelisted mcp_call (`mcp:guarded-lab/test_ping`) approved")

        r_deny = bridge.dispatch(
            ws,
            {
                "id": "m2",
                "tool": "mcp_call",
                "params": {"server": "guarded-lab", "name": "test_echo", "arguments": {"message": "blocked"}},
            },
            svc.cfg,
            svc.approver,
            mcp_mgr=svc.mcp_mgr,
        )
        check(r_deny["ok"] is False and "not approved" in r_deny["error"], "non-whitelisted mcp_call on `ask` server blocked")
    finally:
        svc.stop()


def test_gui_6tab_mcp_smoke(tmp_dir: Path, srv_script: Path) -> None:
    import tkinter as tk
    import gui_console

    ws = tmp_dir / "ws_gui6"
    ws.mkdir(parents=True)
    svc = daemon.BridgeDaemonService(
        cfg={
            "policy": "ask",
            "mcp_servers": {
                "demo-stdio": {
                    "command": sys.executable,
                    "args": ["-u", str(srv_script)],
                    "cwd": str(tmp_dir),
                }
            },
        },
        test_workspace=str(ws),
        quiet=True,
    )
    root = tk.Tk()
    root.withdraw()
    svc.mcp_mgr.probe_server("demo-stdio")
    app = gui_console.BridgeConsoleWindow(svc, root=root)
    app.refresh_all_views()
    check(len(app.nb.tabs()) == 7, "GUI console has 7 tabs including MCP Services and Audit Logs")
    check("demo-stdio" in app.mcp_tree.get_children(), "MCP treeview lists configured demo-stdio server")
    app.mcp_tree.selection_set("demo-stdio")
    app._on_mcp_tree_select()
    check(app.mcp_id_var.get() == "demo-stdio", "selecting MCP server populates editor form")
    check(len(app.mcp_tool_cb["values"]) == 2, f"demo-stdio exposes 2 tools before search: {app.mcp_tool_cb['values']}")

    # Verify MCP Tool Search filters both server list & tool inspector dropdown
    app.mcp_tool_search_var.set("ping")
    app.refresh_all_views()
    check("demo-stdio" in app.mcp_tree.get_children(), "MCP tool search keeps server with matching tool")
    check(
        list(app.mcp_tool_cb["values"]) == ["test_ping"],
        f"MCP tool search filters inspector dropdown to matching tool: {app.mcp_tool_cb['values']}",
    )
    app.mcp_tool_search_var.set("zz_no_such_tool")
    app.refresh_all_views()
    check(len(app.mcp_tree.get_children()) == 0, "MCP tool search hides servers with no matching tool")
    app.mcp_tool_search_var.set("")
    app.refresh_all_views()
    check("demo-stdio" in app.mcp_tree.get_children(), "Clearing MCP tool search restores server list")

    root.update_idletasks()
    app._on_close()
    print("[ok] GUI 7-tab MCP configuration, tool search & inspector verified")


def main() -> int:
    tmp_dir = ROOT / "test" / "mcp_gui_suite"
    shutil.rmtree(tmp_dir, ignore_errors=True)
    tmp_dir.mkdir(parents=True)
    srv_script = _write_mock_stdio_server(tmp_dir)

    test_stdio_keepalive_and_secrets(tmp_dir, srv_script)
    test_streamable_http_json_and_sse(tmp_dir)
    test_claude_json_import_and_mcp_approval(tmp_dir, srv_script)
    test_gui_6tab_mcp_smoke(tmp_dir, srv_script)
    print("ALL MCP MANAGER & GUI TESTS PASS")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AssertionError as exc:
        print(str(exc))
        sys.exit(1)
