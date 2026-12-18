#!/usr/bin/env python3
"""End-to-end automated tests for unified daemon, redlines, whitelist, AI auto-review, and GUI."""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import auto_reviewer
import daemon
import policy_engine


def check(cond: bool, label: str) -> None:
    if not cond:
        raise AssertionError("FAIL: " + label)
    print("[ok] " + label)


def test_redlines_and_anti_bypass() -> None:
    eng = policy_engine.PolicyEngine({"policy": "allow_all"}, interactive_cli_fallback=False)

    # 1. Direct built-in redlines must block EVEN under allow_all
    for bad in [
        "format D: /q",
        "diskpart",
        "bcdedit /set testsigning on",
        "vssadmin delete shadows /all /quiet",
        "reg delete HKLM\\Software\\Test /f",
        "rd /s /q C:\\",
        "rmdir /s /q C:\\Windows",
        "rm -rf /",
        "shutdown /s /t 0",
    ]:
        v = eng.evaluate_static(bad)
        check(not v.approved and v.stage == "redline", f"redline blocks direct [{bad}] even in allow_all")

    # 2. Wrapper peeling + caret unescaping + compound splitting
    ps_cmd = "Remove-Item C:\\Windows -Recurse -Force"
    b64_ps = base64.b64encode(ps_cmd.encode("utf-16le")).decode("ascii")
    obfuscated = [
        'cmd /c "echo hello & f^o^r^m^a^t D:"',
        f"powershell -NoProfile -EncodedCommand {b64_ps}",
        'powershell -c "rd /s /q C:\\"',
        "echo harmless && diskpart",
    ]
    for bad in obfuscated:
        v = eng.evaluate_static(bad)
        check(not v.approved and v.stage == "redline", f"redline penetrates wrapper/caret [{bad[:48]}]")

    # 3. Quoted strings should NOT false-positive
    safe_quoted = 'echo "format D: and diskpart and rm -rf /"'
    v_safe = eng.evaluate_static(safe_quoted)
    check(v_safe.approved and v_safe.stage == "policy_allow", "quoted destructive text in echo is NOT blocked")

    # 4. Custom redline CRUD
    ok, _ = eng.add_custom_redline("prefix", "git push --force", name="禁止强推", persist=False)
    check(ok, "added custom redline")
    v_custom = eng.evaluate_static("git push --force origin main")
    check(not v_custom.approved and v_custom.stage == "redline", "custom redline blocks git push --force")


def test_whitelist_and_banned_prefixes() -> None:
    eng = policy_engine.PolicyEngine(
        {"policy": "allowlist", "allowlist": ["dir", "git status"]},
        interactive_cli_fallback=False,
    )

    # Normal prefix match
    check(eng.evaluate_static("dir /b").approved, "whitelist allows `dir /b`")
    check(eng.evaluate_static("dir & git status").approved, "whitelist allows compound when ALL segments match")

    # Anti-bypass checks
    check(not eng.evaluate_static("dir & calc").approved, "whitelist blocks `dir & calc` compound bypass")
    check(not eng.evaluate_static("dir > out.txt").approved, "whitelist blocks shell redirection `dir > out.txt`")
    check(not eng.evaluate_static("dir_evil.exe").approved, "whitelist uses token boundary (`dir` != `dir_evil`)")

    # Banned broad interpreter prefixes
    ok_py, msg_py = eng.add_whitelist_rule("prefix", "python", persist=False)
    check(not ok_py and "宽泛" in msg_py, "blocks adding bare `python` to prefix whitelist")
    ok_cmd, _ = eng.add_whitelist_rule("prefix", "cmd /c", persist=False)
    check(not ok_cmd, "blocks adding `cmd /c` to prefix whitelist")
    ok_script, _ = eng.add_whitelist_rule("prefix", "python test_interactive.py", persist=False)
    check(ok_script, "allows adding specific script `python test_interactive.py` to prefix whitelist")

    # Safe proposal check
    prop_eval = policy_engine.propose_safe_whitelist_rule('python -c "print(1)"')
    check(not prop_eval["can_persist_prefix"], "`python -c` cannot persist as prefix rule")
    prop_git = policy_engine.propose_safe_whitelist_rule("git diff HEAD~1")
    check(prop_git["can_persist_prefix"] and prop_git["prefix"] == "git diff", "`git diff` proposes `git diff` prefix")


def test_auto_review_and_human_ticket(tmp_ws: Path) -> None:
    orig_http = auto_reviewer._http_json_request
    mock_state = {"mode": "approve_low"}

    def _fake_http(url, method="POST", headers=None, payload=None, timeout_s=15.0):
        if method == "GET":
            return {"data": [{"id": "mock-guardian-v1"}, {"id": "mock-guardian-pro"}]}
        m = mock_state["mode"]
        if m == "approve_low":
            reply = '{"verdict":"approve","risk":"low","reason":"安全的只读查看操作"}'
        elif m == "approve_medium":
            reply = '{"verdict":"approve","risk":"medium","reason":"工作区内常规测试命令"}'
        elif m == "deny":
            reply = '{"verdict":"deny","risk":"high","reason":"发现恶意凭据窃取行为"}'
        else:
            reply = "NOT VALID JSON AT ALL"
        return {
            "id": "chatcmpl-mock",
            "model": "mock-guardian-v1",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": reply}}],
        }

    auto_reviewer._http_json_request = _fake_http
    try:
        rev = auto_reviewer.AutoReviewer(
            {
                "mode": "balanced",
                "provider": "openai",
                "model": "mock-guardian-v1",
                "api_key": "mock-key-for-unit-test",
            },
            secret_dir=tmp_ws,
        )
        models = rev.fetch_models()
        check("mock-guardian-v1" in models, "AutoReviewer.fetch_models parses model list")
        ok_conn, _ = rev.test_connection()
        check(ok_conn, "AutoReviewer.test_connection succeeds")

        eng = policy_engine.PolicyEngine(
            {"policy": "ask"},
            auto_reviewer=rev,
            interactive_cli_fallback=False,
        )

        # 1. Balanced mode approves medium-risk normal command
        mock_state["mode"] = "approve_medium"
        v1 = eng.approve_with_detail(tmp_ws, "run_command", "pytest tests/", source="shell")
        check(v1.approved and v1.stage == "auto_review", "balanced AI Auto-Review approves medium-risk test command")

        # 2. Strict mode escalates medium-risk -> human GUI ticket!
        rev.update_settings(mode="strict", persist_secret=False)
        captured_tickets = []

        def _auto_gui_approver(ticket: policy_engine.PendingApprovalTicket) -> None:
            captured_tickets.append(ticket)
            threading.Timer(0.05, lambda: eng.resolve_ticket(ticket.ticket_id, approved=True, scope="session")).start()

        eng.set_gui_presenter(_auto_gui_approver)
        v2 = eng.approve_with_detail(tmp_ws, "run_command", "npm test", source="shell")
        check(v2.approved and v2.stage == "human", "strict AI Auto-Review escalates medium-risk to GUI popup & resolves")
        check(
            len(captured_tickets) == 1 and "保守模式转人工" in captured_tickets[0].escalation_note,
            "GUI popup received strict-mode escalation note",
        )

        # Next identical `npm test` hits session grant without calling AI or GUI
        v2_repeat = eng.approve_with_detail(tmp_ws, "run_command", "npm test", source="shell")
        check(v2_repeat.approved and v2_repeat.stage == "session", "session grant auto-approves subsequent `npm test`")

        # 3. Hard Guardrail: static high_risk forces human popup even when AI outputs approve+low
        rev.update_settings(mode="balanced", persist_secret=False)
        mock_state["mode"] = "approve_low"

        def _auto_gui_denier(ticket: policy_engine.PendingApprovalTicket) -> None:
            captured_tickets.append(ticket)
            threading.Timer(0.05, lambda: eng.resolve_ticket(ticket.ticket_id, approved=False, scope="once")).start()

        eng.set_gui_presenter(_auto_gui_denier)
        v3 = eng.approve_with_detail(tmp_ws, "run_command", "taskkill /IM notepad.exe", source="mcp")
        check(not v3.approved and v3.stage == "human", "static high_risk command forces human popup even when AI outputs approve")
        check("高危护栏转人工" in captured_tickets[-1].escalation_note, "high-risk guardrail annotation recorded")

        # 4. Explicit AI deny
        mock_state["mode"] = "deny"
        v4 = eng.approve_with_detail(tmp_ws, "run_command", "type secret.txt", source="mcp")
        check(not v4.approved and v4.stage == "auto_review", "AI Auto-Review explicit deny blocks command immediately")

        # 5. Malformed JSON fail-safe -> escalates to GUI
        mock_state["mode"] = "broken_json"
        v5 = eng.approve_with_detail(tmp_ws, "run_command", "whoami", source="shell")
        check(not v5.approved and v5.stage == "human", "malformed AI JSON safely escalates to human GUI")
    finally:
        auto_reviewer._http_json_request = orig_http


def test_unified_daemon_single_process() -> None:
    ws = ROOT / "test" / "unified_daemon_ws"
    shutil.rmtree(ws, ignore_errors=True)
    ws.mkdir(parents=True)

    # 1. Seed both .mcp and .shell via daemon.py --seed --once
    r_seed = subprocess.run(
        [sys.executable, str(ROOT / "daemon.py"), "--seed", "--once", "--test-workspace", str(ws), "--quiet"],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    check(r_seed.returncode == 0, f"daemon --seed exit 0 (stderr={r_seed.stderr!r})")
    check((ws / ".mcp" / "manifest.json").is_file(), "daemon seeded .mcp/manifest.json")
    check((ws / ".shell" / "console.txt").is_file(), "daemon seeded .shell/console.txt")

    # 2. Submit BOTH an MCP request AND a persistent shell command AND a redlined MCP request simultaneously
    (ws / ".mcp" / "req" / "u-echo.json").write_text(
        json.dumps({"id": "u-echo", "tool": "echo", "params": {"text": "unified-mcp-ok"}}),
        encoding="utf-8",
    )
    (ws / ".mcp" / "req" / "u-redline.json").write_text(
        json.dumps({"id": "u-redline", "tool": "run_command", "params": {"command": "diskpart"}}),
        encoding="utf-8",
    )
    with (ws / ".shell" / "console.txt").open("a", encoding="utf-8") as fh:
        fh.write("echo unified-shell-ok\n")

    r_run = subprocess.run(
        [
            sys.executable,
            str(ROOT / "daemon.py"),
            "--once",
            "--wait-after-tick",
            "--wait-timeout",
            "20",
            "--policy",
            "allow_all",
            "--test-workspace",
            str(ws),
            "--quiet",
        ],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    check(r_run.returncode == 0, f"daemon --once --wait-after-tick exit 0 (stderr={r_run.stderr!r})")

    res_echo = json.loads((ws / ".mcp" / "res" / "u-echo.json").read_text(encoding="utf-8"))
    check(res_echo["ok"] is True and res_echo["result"]["text"] == "unified-mcp-ok", "unified daemon processed .mcp echo")

    res_red = json.loads((ws / ".mcp" / "res" / "u-redline.json").read_text(encoding="utf-8"))
    check(res_red["ok"] is False and res_red["result"]["stage"] == "redline", "unified daemon blocked redline on .mcp even in allow_all")

    shell_txt = (ws / ".shell" / "console.txt").read_text(encoding="utf-8", errors="replace")
    check(
        "unified-shell-ok" in shell_txt and shell_txt.rstrip("\n").endswith("[END]\n[READY]"),
        "unified daemon processed .shell command to [READY]",
    )


def test_gui_smoke() -> None:
    import os
    import tkinter as tk
    import gui_console
    import tray_icon

    ws = ROOT / "test" / "gui_smoke_ws"
    shutil.rmtree(ws, ignore_errors=True)
    ws.mkdir(parents=True)
    cfg_file = ws / "config.json"

    svc = daemon.BridgeDaemonService(
        cfg={"policy": "ask", "allowlist": ["echo", "git status"]},
        config_path=cfg_file,
        test_workspace=str(ws),
        quiet=True,
    )
    root = tk.Tk()
    root.withdraw()
    app = gui_console.BridgeConsoleWindow(svc, root=root, lang="zh", enable_tray=(os.name == "nt"))
    app.refresh_all_views()
    if os.name == "nt":
        check(app.tray is not None and app.tray.is_running, "Win32 SystemTrayIcon started cleanly")
    check("Gemini Desktop Bridge" in root.title(), "GUI window title updated to Gemini Desktop Bridge")
    check("myesxc" in app.footer_author_lbl.cget("text"), "Footer displays GitHub author @myesxc")
    check(
        "github.com/myesxc/gemini-desktop-bridge" in app.footer_link_lbl.cget("text"),
        "Footer displays clickable project GitHub repository URL",
    )
    min_w, min_h = root.minsize()
    check(
        min_w >= app._top_bar.winfo_reqwidth() and min_w >= 860 and min_h >= 560,
        f"GUI enforces non-clipping minimum window size ({min_w}x{min_h})",
    )
    app.sandbox_cmd_var.set('cmd /c "format D:"')
    app._run_sandbox_test()
    check("红线硬拦截" in app.sandbox_res_var.get(), "GUI sandbox tester accurately flags wrapped redline (zh)")

    # Verify live switch to English UI (`en`) + approval popup in English
    app.set_language("en")
    check("Unified Guardian Console" in root.title(), "GUI dynamically switches window title to English")
    app.sandbox_cmd_var.set('cmd /c "format D:"')
    app._run_sandbox_test()
    check("Redline Block" in app.sandbox_res_var.get(), "GUI sandbox tester localizes verdict in English (en)")

    # Regression test: heavy-content approval popup must keep bottom buttons anchored & unclipped even at minsize
    now_ts = time.time()
    heavy_ticket = policy_engine.PendingApprovalTicket(
        ticket_id="tk-popup-heavy",
        source="shell",
        workspace=str(ws),
        session_id="c_a11851d76192c06b",
        display_workspace=(
            r"D:\gemini-webcodex\gemini-desktop-bridge ; D:\gemini-webcodex\mcp-test-lab ; "
            r"D:\gemini-webcodex\another-long-project-folder ; D:\gemini-webcodex\extra-module"
        ),
        cwd=r"D:\gemini-webcodex\gemini-desktop-bridge",
        tool="run_command",
        command="cd /d D:\\project && " + " && ".join(f"echo step-{i}-long-command-segment" for i in range(12)),
        redacted_command="cd /d D:\\project && " + " && ".join(f"echo step-{i}-long-command-segment" for i in range(12)),
        high_risk=True,
        risk_reasons=["包含文件/目录删除操作", "包含内联脚本或动态代码执行"],
        proposal={"can_persist_prefix": True, "prefix": "git checkout", "reason": "可安全提取命令前缀 `git checkout` 加入白名单"},
        created_at=now_ts,
        expires_at=now_ts + 300.0,
        escalation_note="🤖 AI Auto-Review escalated (ICOM): Multi-step branch modification requires human confirmation.",
    )
    with app.engine._lock:
        app.engine._pending_tickets[heavy_ticket.ticket_id] = heavy_ticket
    app.popup.show_or_refresh()
    pwin = app.popup.win
    check(pwin is not None and pwin.winfo_exists(), "Approval popup window created")
    check("Command Security Approval" in pwin.title(), "Approval popup renders in English when lang=en")
    check(app.popup._btns_frame.pack_info().get("side") == "bottom", "Approval popup buttons are bottom-anchored first")
    p_min_w, p_min_h = pwin.minsize()
    pwin.geometry(f"{p_min_w}x{p_min_h}+40+40")
    pwin.update_idletasks()
    btns_children = app.popup._btns_frame.winfo_children()
    btn_texts = [b.cget("text") for b in btns_children]
    check(len(btns_children) == 4 and "✓ Allow Once" in btn_texts and "✕ Deny" in btn_texts, "All 4 English approval buttons created")
    btns_bottom = app.popup._btns_frame.winfo_y() + app.popup._btns_frame.winfo_height()
    outer_h = app.popup._outer_frame.winfo_height()
    check(
        app.popup._btns_frame.winfo_height() >= 24 and btns_bottom <= outer_h + 2,
        f"Approval buttons remain fully visible at popup minsize ({p_min_w}x{p_min_h}, btns_bottom={btns_bottom}, outer_h={outer_h})",
    )
    app.engine.resolve_ticket(heavy_ticket.ticket_id, approved=False, scope="once")
    app.popup.close()

    # Verify title bar displays version number (v0.5.0)
    import bridge
    check(f"v{bridge.BRIDGE_VERSION}" in root.title(), f"Main window title shows version v{bridge.BRIDGE_VERSION}: {root.title()}")

    # Verify Close Confirmation Dialog, Remember preference persistence, in-app Reset button, Minimize-to-Tray & Restore
    check(app.close_action == "ask", "Default close_action is 'ask'")
    check(str(app.btn_reset_close_pref.cget("state")) == "disabled", "Reset Close Prompt button is disabled when close_action='ask'")
    app._on_window_close_button()
    check(app._close_dlg is not None and app._close_dlg.winfo_exists(), "Clicking X opens Close Confirmation Dialog")
    check(app._close_remember_var is not None, "Close Confirmation Dialog exposes 'Remember my choice' checkbox")
    app._close_dlg.destroy()
    app._close_dlg = None

    app.set_close_preference("minimize", persist=True)
    saved_cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
    check(saved_cfg.get("close_action") == "minimize", "Remembered close_action persisted to config.json")
    check("Minimize" in app.footer_close_pref_btn.cget("text"), "Footer shows active remembered close action reset button")
    check(str(app.btn_reset_close_pref.cget("state")) == "normal", "Reset Close Prompt button is enabled when close_action='minimize'")

    app._on_window_close_button()
    check(app._in_tray and root.state() == "withdrawn", "With close_action=minimize, X minimizes directly to system tray")

    # Verify approval popup STILL surfaces cleanly while main window is hidden in system tray
    with app.engine._lock:
        app.engine._pending_tickets[heavy_ticket.ticket_id] = heavy_ticket
    app.popup.show_or_refresh()
    check(
        app.popup.win is not None and app.popup.win.winfo_exists() and app.popup.win.state() == "normal",
        "Approval popup still pops up on desktop while main window is minimized to system tray",
    )
    app.engine.resolve_ticket(heavy_ticket.ticket_id, approved=False, scope="once")
    app.popup.close()

    app.restore_from_tray()
    check(not app._in_tray, "restore_from_tray restores window from system tray")
    app.btn_reset_close_pref.invoke()
    saved_cfg2 = json.loads(cfg_file.read_text(encoding="utf-8"))
    check(saved_cfg2.get("close_action") == "ask", "In-app Reset Close Prompt button restores 'ask' in config.json")
    check(str(app.btn_reset_close_pref.cget("state")) == "disabled", "Reset Close Prompt button returns to disabled after reset")

    tray_ref = app.tray
    root.update_idletasks()
    app._on_close()
    if tray_ref is not None:
        check(not tray_ref.is_running, "Win32 SystemTrayIcon stopped cleanly on exit")
    print(f"[ok] Bilingual GUI, tray icon, close dialog & popup verified (console_min={min_w}x{min_h}, popup_min={p_min_w}x{p_min_h})")


def test_gemini_connected_folders_resolution() -> None:
    import tkinter as tk
    import bridge
    import gui_console
    import workspace_resolver

    base = ROOT / "test" / "gemini_cf_suite"
    shutil.rmtree(base, ignore_errors=True)
    tasks_root = base / "tasks"
    ws_bound = tasks_root / "user1" / "c_1111aaaa" / "workspace"
    ws_empty = tasks_root / "user1" / "c_2222bbbb" / "workspace"
    ws_user2 = tasks_root / "user2" / "c_3333cccc" / "workspace"
    ws_user10 = tasks_root / "user10" / "c_4444dddd" / "workspace"
    real_proj = base / "real_project_dir"
    user2_proj = base / "user2_project_dir"
    ws_bound.mkdir(parents=True)
    ws_empty.mkdir(parents=True)
    ws_user2.mkdir(parents=True)
    ws_user10.mkdir(parents=True)
    real_proj.mkdir(parents=True)
    user2_proj.mkdir(parents=True)
    (real_proj / "hello.txt").write_text("from-real-workspace", encoding="utf-8")

    cf_file = base / "connected_folders.json"
    cf_file.write_text(
        json.dumps(
            {
                "version": 1,
                "accounts": {
                    "acct-hash-1": {
                        "userAlias": "user1",
                        "mounted": [str(real_proj)],
                        "byChat": {
                            "c_1111aaaa": [str(real_proj)],
                        },
                    },
                    "acct-hash-2": {
                        "userAlias": "user2",
                        "mounted": [str(user2_proj)],
                        "byChat": {
                            "c_3333cccc": [str(user2_proj)],
                        },
                    },
                },
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    # Verify multi-user auto-discovery (accounts=["*"]) finds user1, user2, user10 in natural order
    discovered = list(bridge.discover_workspaces(tasks_root, ["*"]))
    discovered_accts = [workspace_resolver.extract_session_info(w)[1] for w in discovered]
    check(
        discovered_accts == ["user1", "user1", "user2", "user10"],
        f"auto-discovery finds all users in natural order, got {discovered_accts}",
    )

    resolver = workspace_resolver.GeminiWorkspaceResolver(cf_file)
    check(workspace_resolver.extract_session_info(ws_bound) == ("c_1111aaaa", "user1"), "extracts session_id `c_1111aaaa`")
    check(resolver.format_display_workspace(ws_bound) == str(real_proj), "bound chat resolves real Gemini workspace path")
    check(resolver.format_display_workspace(ws_empty) == "", "unbound chat formats workspace path as empty string")
    check(resolver.format_display_workspace(ws_user2) == str(user2_proj), "user2 chat resolves real Gemini workspace path via userAlias")

    # Verify bridge read_file & run_command treat configured folder as allowed root & default cwd
    cfg_path = base / "data" / "config.json"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg = {"tasks_root": str(tasks_root), "accounts": ["*"], "policy": "ask", "connected_folders_path": str(cf_file)}
    rf = bridge.tool_read_file(ws_bound, {"path": "hello.txt"}, cfg)
    check(rf["content"] == "from-real-workspace", "read_file resolves relative path inside Gemini-selected workspace")
    rc = bridge.tool_run_command(ws_bound, {"command": "cd"}, cfg=cfg)
    check(str(real_proj).lower() in rc["stdout"].lower(), "run_command defaults cwd to Gemini-selected workspace")

    # Seed an automatic session title via `.shell/meta.json` for user1 bound chat
    (ws_bound / ".shell").mkdir(parents=True, exist_ok=True)
    (ws_bound / ".shell" / "meta.json").write_text(
        json.dumps({"title": "Auto Build Task"}, ensure_ascii=False), encoding="utf-8"
    )

    # Verify GUI displays all users in one unified 7-column table (account, session_id, session_name, workspace, ...)
    svc = daemon.BridgeDaemonService(cfg=cfg, config_path=cfg_path, data_dir=cfg_path.parent, quiet=True)
    root = tk.Tk()
    root.withdraw()
    app = gui_console.BridgeConsoleWindow(svc, root=root)
    app.refresh_all_views()

    check(
        tuple(app.sess_tree["columns"]) == ("account", "session_id", "session_name", "workspace", "shell_mode", "pid", "backend"),
        f"Session tree has 7 columns without user_name: {app.sess_tree['columns']}",
    )
    vals_bound = app.sess_tree.item(str(ws_bound), "values")
    vals_empty = app.sess_tree.item(str(ws_empty), "values")
    vals_u2 = app.sess_tree.item(str(ws_user2), "values")
    check(
        vals_bound[0] == "user1"
        and vals_bound[1] == "c_1111aaaa"
        and vals_bound[2] == "Auto Build Task"
        and vals_bound[3] == str(real_proj),
        f"GUI row for user1 bound chat shows account, c_*, auto meta.json title & workspace: {vals_bound}",
    )
    check(
        vals_empty[0] == "user1" and vals_empty[1] == "c_2222bbbb" and vals_empty[3] == "",
        f"GUI row for user1 unbound chat shows account, c_* and empty workspace: {vals_empty}",
    )
    check(
        vals_u2[0] == "user2" and vals_u2[1] == "c_3333cccc" and vals_u2[3] == str(user2_proj),
        f"GUI row for user2 chat appears in unified session list: {vals_u2}",
    )

    # Verify editable Session Name persistence & live Session Name Search
    app.set_session_label("user2", "c_3333cccc", "Refactor Task", persist=True)
    app.refresh_all_views()
    vals_u2_named = app.sess_tree.item(str(ws_user2), "values")
    check(vals_u2_named[2] == "Refactor Task", f"GUI displays saved session_name: {vals_u2_named}")
    saved_labels = json.loads(cfg_path.read_text(encoding="utf-8"))
    check(
        saved_labels.get("session_labels", {}).get("user2/c_3333cccc") == "Refactor Task",
        "session_labels persisted to config.json",
    )

    app.sess_search_var.set("Refactor")
    app.refresh_all_views()
    check(
        list(app.sess_tree.get_children()) == [str(ws_user2)],
        f"Session name search filters to matching row only: {app.sess_tree.get_children()}",
    )
    app.sess_search_var.set("Auto Build")
    app.refresh_all_views()
    check(
        list(app.sess_tree.get_children()) == [str(ws_bound)],
        f"Session name search matches auto meta.json title: {app.sess_tree.get_children()}",
    )
    app.sess_search_var.set("")
    app.refresh_all_views()
    check(len(app.sess_tree.get_children()) == 4, "Clearing session name search restores all 4 sessions")
    app._on_close()


def test_audit_logs_and_data_dir_migration() -> None:
    import datetime
    import os
    import audit_logger
    import bridge
    import daemon
    import gui_console
    import tkinter as tk

    # 1. Default user-home data directory sits beside `.gemini`
    prev_env = os.environ.pop("GDB_DATA_DIR", None)
    try:
        default_dir = bridge.get_data_dir()
        check(
            default_dir == (Path.home() / ".gemini-desktop-bridge").resolve(),
            f"default data dir should be %USERPROFILE%\\.gemini-desktop-bridge, got {default_dir}",
        )
    finally:
        if prev_env is not None:
            os.environ["GDB_DATA_DIR"] = prev_env

    tmp = ROOT / "test" / "audit_migration_test"
    shutil.rmtree(tmp, ignore_errors=True)
    legacy_dir = tmp / "legacy_app"
    new_data_dir = tmp / ".gemini-desktop-bridge"
    legacy_dir.mkdir(parents=True)

    # 2. Legacy config & secret migration (non-destructive, does not overwrite existing)
    (legacy_dir / "config.json").write_text('{"policy": "allowlist"}', encoding="utf-8")
    (legacy_dir / ".auto_review_secret.json").write_text('{"api_key": "k-old"}', encoding="utf-8")
    (legacy_dir / ".mcp_secrets.json").write_text('{"s1": {"bearer_token": "tok"}}', encoding="utf-8")

    migrated = bridge.ensure_data_dir(data_dir=new_data_dir, migrate_from=legacy_dir)
    check(migrated == new_data_dir.resolve(), "ensure_data_dir returns resolved target")
    check((new_data_dir / "config.json").is_file(), "migrated config.json into .gemini-desktop-bridge")
    check((new_data_dir / ".auto_review_secret.json").is_file(), "migrated .auto_review_secret.json")
    check((new_data_dir / ".mcp_secrets.json").is_file(), "migrated .mcp_secrets.json")
    # Modify destination and ensure second call does not overwrite
    (new_data_dir / "config.json").write_text('{"policy": "ask"}', encoding="utf-8")
    bridge.ensure_data_dir(data_dir=new_data_dir, migrate_from=legacy_dir)
    check('"ask"' in (new_data_dir / "config.json").read_text(encoding="utf-8"), "existing destination config preserved")

    # 3. Daily JSONL rotation, secret redaction & 180-day max retention pruning
    ref_day = datetime.date(2026, 12, 18)
    check(audit_logger.clamp_retention_days(999) == 180, "retention days capped at 180 (half a year)")
    al = audit_logger.AuditLogger(data_dir=new_data_dir, retention_days=365, today_fn=lambda: ref_day)
    check(al.retention_days == 180, "AuditLogger enforces 180-day max cap")

    # Seed expired (180d & 200d old) and valid (179d old) daily log files
    old_200 = (ref_day - datetime.timedelta(days=200)).isoformat()
    old_180 = (ref_day - datetime.timedelta(days=180)).isoformat()
    keep_179 = (ref_day - datetime.timedelta(days=179)).isoformat()
    (al.commands_dir / f"{old_200}.jsonl").write_text('{"command":"ancient"}\n', encoding="utf-8")
    (al.commands_dir / f"{old_180}.jsonl").write_text('{"command":"expired"}\n', encoding="utf-8")
    (al.commands_dir / f"{keep_179}.jsonl").write_text('{"command":"kept"}\n', encoding="utf-8")
    (al.mcp_dir / f"{old_200}.jsonl").write_text('{"tool":"old_mcp"}\n', encoding="utf-8")
    (al.mcp_dir / f"{keep_179}.jsonl").write_text('{"tool":"kept_mcp"}\n', encoding="utf-8")

    removed = al.cleanup_expired_logs(today=ref_day)
    check(removed == 3, f"pruned 3 expired daily files (>=180d), got {removed}")
    check(not (al.commands_dir / f"{old_200}.jsonl").exists(), "200-day command log removed")
    check(not (al.commands_dir / f"{old_180}.jsonl").exists(), "180-day command log removed")
    check((al.commands_dir / f"{keep_179}.jsonl").exists(), "179-day command log retained")
    check(not (al.mcp_dir / f"{old_200}.jsonl").exists(), "200-day MCP log removed")
    check((al.mcp_dir / f"{keep_179}.jsonl").exists(), "179-day MCP log retained")

    # 4. End-to-end daemon command & MCP audit logging + secret redaction + GUI Audit Logs tab
    ws = tmp / "tasks" / "user1" / "c_audit01" / "workspace"
    ws.mkdir(parents=True)
    cfg = {
        "tasks_root": str(tmp / "tasks"),
        "accounts": ["user1"],
        "policy": "ask",
        "whitelist_rules": [{"kind": "prefix", "pattern": "echo", "enabled": True}],
        "audit_retention_days": 180,
    }
    svc = daemon.BridgeDaemonService(cfg=cfg, config_path=new_data_dir / "config.json", data_dir=new_data_dir, quiet=True)
    svc.seed_all(force=True)

    # Trigger an allowed command (with secret token) and a redline-blocked command
    v1 = svc.approver.approve_with_detail(ws, "run_command", "echo Bearer secret_token_12345678", source="shell")
    v2 = svc.approver.approve_with_detail(ws, "run_command", "format C: /fs:ntfs", source="shell")
    check(v1.approved and not v2.approved, "command verdicts produced for audit")

    # Trigger an MCP bus request with sensitive key in arguments
    req_path = ws / ".mcp" / "req" / "audit-echo-1.json"
    req_path.write_text(
        json.dumps({"id": "audit-echo-1", "tool": "echo", "params": {"text": "hi", "api_key": "supersecret999"}}),
        encoding="utf-8",
    )
    svc.tick_once(async_mode=False)

    today_str = datetime.date.today().isoformat()
    cmd_entries = svc.audit_logger.read_entries("commands", date_str=today_str)
    mcp_entries = svc.audit_logger.read_entries("mcp", date_str=today_str)
    check(len(cmd_entries) >= 2, f"expected >=2 command audit entries today, got {len(cmd_entries)}")
    check(len(mcp_entries) >= 1, f"expected >=1 MCP audit entries today, got {len(mcp_entries)}")
    check("secret_token_12345678" not in json.dumps(cmd_entries), "Bearer token redacted in command audit log")
    check("supersecret999" not in json.dumps(mcp_entries), "api_key redacted in MCP audit log")

    # Verify GUI 7th tab (`Audit Logs`) renders both command & MCP entries in zh and en
    root = tk.Tk()
    root.withdraw()
    app = gui_console.BridgeConsoleWindow(svc, root=root, lang="zh", enable_tray=False)
    app.refresh_audit_view(force=True)
    check(len(app.audit_tree.get_children()) >= 2, "GUI Audit Logs tab displays command entries")
    app.audit_cat_var.set("mcp")
    app._on_audit_category_changed()
    check(len(app.audit_tree.get_children()) >= 1, "GUI Audit Logs tab displays MCP entries")
    app.set_language("en")
    app.refresh_audit_view(force=True)
    check("Audit Logs" in app.nb.tab(app.tab_audit, "text"), "GUI Audit Logs tab translates to English")
    app._on_close()


def test_auto_review_proxy_bypass_and_retry() -> None:
    import http.client
    import io
    import urllib.error

    # 1. Private/local host detection
    check(auto_reviewer._is_private_or_local_host("http://" + "10.0.0.10:8002/v1"), "10.x is private")
    check(auto_reviewer._is_private_or_local_host("http://" + "192.168.1.50:11434/v1"), "192.168.x is private")
    check(auto_reviewer._is_private_or_local_host("http://" + "172.16.0.5:8000/v1"), "172.16.x is private")
    check(auto_reviewer._is_private_or_local_host("http://" + "127.0.0.1:11434/v1"), "127.0.0.1 is local")
    check(auto_reviewer._is_private_or_local_host("http://" + "localhost:8000/v1"), "localhost is local")
    check(not auto_reviewer._is_private_or_local_host("https://" + "example.com/v1"), "example.com is public")

    # 2. Private URL always bypasses proxy, and retries once on transient RemoteDisconnected
    orig_build = auto_reviewer._build_opener
    calls = []

    class _FakeResp:
        def __init__(self, body: bytes):
            self._body = body
        def read(self) -> bytes:
            return self._body
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False

    class _FlakyOpener:
        def __init__(self, bypass: bool, fail_first: bool = True, http_err: int = 0):
            self.bypass = bypass
            self.fail_first = fail_first
            self.http_err = http_err
        def open(self, req, timeout=15.0):
            calls.append((req.full_url, self.bypass, req.get_header("Connection")))
            if self.http_err:
                raise urllib.error.HTTPError(req.full_url, self.http_err, "Unauthorized", {}, io.BytesIO(b"bad key"))
            if self.fail_first and len(calls) == 1:
                raise http.client.RemoteDisconnected("Remote end closed connection without response")
            return _FakeResp(b'{"ok": true}')

    try:
        auto_reviewer._build_opener = lambda url, bypass_proxy=False: _FlakyOpener(bypass_proxy, fail_first=True)
        res = auto_reviewer._http_json_request("http://" + "10.0.0.10:8002/v1/models", method="GET", retries=1)
        check(res == {"ok": True}, f"expected retry success, got {res}")
        check(len(calls) == 2 and calls[0][1] is True and calls[1][1] is True, f"private URL must always bypass proxy: {calls}")
        check(calls[0][2] == "close", f"expected Connection: close header, got {calls[0][2]}")

        # 3. Public URL tries default proxy first, then falls back to direct on retry
        calls.clear()
        res2 = auto_reviewer._http_json_request("https://" + "example.com/v1/models", method="GET", retries=1)
        check(res2 == {"ok": True}, "public URL retry fallback succeeds")
        check(len(calls) == 2 and calls[0][1] is False and calls[1][1] is True, f"public URL should fallback to direct on retry: {calls}")

        # 4. HTTP 401 does NOT retry
        calls.clear()
        auto_reviewer._build_opener = lambda url, bypass_proxy=False: _FlakyOpener(bypass_proxy, fail_first=False, http_err=401)
        failed_401 = False
        try:
            auto_reviewer._http_json_request("https://" + "example.com/v1/models", method="GET", retries=1)
        except RuntimeError as exc:
            failed_401 = "HTTP 401" in str(exc)
        check(failed_401 and len(calls) == 1, f"HTTP 401 must fail immediately without retry: {calls}")
    finally:
        auto_reviewer._build_opener = orig_build


def main() -> int:
    tmp_ws = ROOT / "test" / "policy_unit_ws"
    shutil.rmtree(tmp_ws, ignore_errors=True)
    tmp_ws.mkdir(parents=True)

    test_redlines_and_anti_bypass()
    test_whitelist_and_banned_prefixes()
    test_auto_review_and_human_ticket(tmp_ws)
    test_auto_review_proxy_bypass_and_retry()
    test_unified_daemon_single_process()
    test_gui_smoke()
    test_gemini_connected_folders_resolution()
    test_audit_logs_and_data_dir_migration()
    print("ALL DAEMON & POLICY TESTS PASS")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AssertionError as exc:
        print(str(exc))
        sys.exit(1)
