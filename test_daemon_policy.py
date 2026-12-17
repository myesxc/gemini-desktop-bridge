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

    # Verify Close Confirmation Dialog, Remember preference persistence, Minimize-to-Tray & Restore
    check(app.close_action == "ask", "Default close_action is 'ask'")
    app._on_window_close_button()
    check(app._close_dlg is not None and app._close_dlg.winfo_exists(), "Clicking X opens Close Confirmation Dialog")
    check(app._close_remember_var is not None, "Close Confirmation Dialog exposes 'Remember my choice' checkbox")
    app._close_dlg.destroy()
    app._close_dlg = None

    app.set_close_preference("minimize", persist=True)
    saved_cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
    check(saved_cfg.get("close_action") == "minimize", "Remembered close_action persisted to config.json")
    check("Minimize" in app.footer_close_pref_lbl.cget("text"), "Footer shows active remembered close action badge")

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
    app.reset_close_preference()
    saved_cfg2 = json.loads(cfg_file.read_text(encoding="utf-8"))
    check(saved_cfg2.get("close_action") == "ask", "reset_close_preference restores 'ask' in config.json")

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
    real_proj = base / "real_project_dir"
    ws_bound.mkdir(parents=True)
    ws_empty.mkdir(parents=True)
    real_proj.mkdir(parents=True)
    (real_proj / "hello.txt").write_text("from-real-workspace", encoding="utf-8")

    cf_file = base / "connected_folders.json"
    cf_file.write_text(
        json.dumps(
            {
                "users": {
                    "acct-1": {
                        "alias": "user1",
                        "mounted": [str(real_proj)],
                        "byChat": {
                            "c_1111aaaa": [str(real_proj)],
                        },
                    }
                }
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    resolver = workspace_resolver.GeminiWorkspaceResolver(cf_file)
    check(workspace_resolver.extract_session_info(ws_bound) == ("c_1111aaaa", "user1"), "extracts session_id `c_1111aaaa`")
    check(resolver.format_display_workspace(ws_bound) == str(real_proj), "bound chat resolves real Gemini workspace path")
    check(resolver.format_display_workspace(ws_empty) == "", "unbound chat formats workspace path as empty string")

    # Verify bridge read_file & run_command treat configured folder as allowed root & default cwd
    cfg = {"tasks_root": str(tasks_root), "accounts": ["user1"], "policy": "ask", "connected_folders_path": str(cf_file)}
    rf = bridge.tool_read_file(ws_bound, {"path": "hello.txt"}, cfg)
    check(rf["content"] == "from-real-workspace", "read_file resolves relative path inside Gemini-selected workspace")
    rc = bridge.tool_run_command(ws_bound, {"command": "cd"}, cfg=cfg)
    check(str(real_proj).lower() in rc["stdout"].lower(), "run_command defaults cwd to Gemini-selected workspace")

    # Verify GUI displays `c_*` in Session ID column and real folder (or empty `""`) in Workspace Path column
    svc = daemon.BridgeDaemonService(cfg=cfg, quiet=True)
    root = tk.Tk()
    root.withdraw()
    app = gui_console.BridgeConsoleWindow(svc, root=root)
    app.refresh_all_views()

    vals_bound = app.sess_tree.item(str(ws_bound.resolve()), "values")
    vals_empty = app.sess_tree.item(str(ws_empty.resolve()), "values")
    check(vals_bound[0] == "c_1111aaaa" and vals_bound[1] == str(real_proj), "GUI row for bound chat shows c_* and real workspace")
    check(vals_empty[0] == "c_2222bbbb" and vals_empty[1] == "", "GUI row for unbound chat shows c_* and empty workspace")
    app._on_close()


def main() -> int:
    tmp_ws = ROOT / "test" / "policy_unit_ws"
    shutil.rmtree(tmp_ws, ignore_errors=True)
    tmp_ws.mkdir(parents=True)

    test_redlines_and_anti_bypass()
    test_whitelist_and_banned_prefixes()
    test_auto_review_and_human_ticket(tmp_ws)
    test_unified_daemon_single_process()
    test_gui_smoke()
    test_gemini_connected_folders_resolution()
    print("ALL DAEMON & POLICY TESTS PASS")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AssertionError as exc:
        print(str(exc))
        sys.exit(1)
