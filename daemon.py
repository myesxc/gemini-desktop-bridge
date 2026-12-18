#!/usr/bin/env python3
"""Unified single-process daemon for gemini-desktop-bridge (Gemini Desktop Bridge).

Merges `bridge.py` (.mcp/req -> .mcp/res tool & dual-transport MCP bus) and
`interactive_shell.py` (.shell/console.txt persistent ConPTY cmd.exe session)
into ONE daemon service governed by a unified security layer:
  1. 命令红线 (Hard Command Redlines)
  2. 命令白名单 (Safe Segment-Aware Whitelist & Session Grants)
  3. 代我审核 (AI Auto-Review / Guardian Reviewer)
  4. 图形化命令审核 (Topmost Graphical Approval Popup & 6-Tab Console)

Usage:
    python daemon.py                       # Start unified daemon + GUI console
    python daemon.py --no-gui              # Headless console daemon
    python daemon.py --once --wait-after-tick --test-workspace <dir>
    python daemon.py --seed --once         # Seed both .mcp and .shell protocols
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import audit_logger
import auto_reviewer
import bridge
import interactive_shell
import mcp_manager
import policy_engine

PID_FILE_NAME = ".daemon.pid"


class BridgeDaemonService:
    """Single-process coordinator running both `.mcp` and `.shell` buses."""

    def __init__(
        self,
        cfg: Dict[str, Any],
        config_path: Optional[Path] = None,
        data_dir: Optional[Path] = None,
        test_workspace: Optional[str] = None,
        shell_exe: str = "cmd.exe",
        interval: float = 0.6,
        idle_timeout: float = 0.0,
        watch_seed: bool = True,
        quiet: bool = False,
        interactive_cli_fallback: bool = False,
    ):
        self.cfg = dict(cfg)
        self.config_path = config_path
        self.data_dir = (
            Path(data_dir).expanduser().resolve()
            if data_dir
            else (config_path.parent.resolve() if config_path else bridge.get_data_dir())
        )
        self.test_workspace = test_workspace
        self.interval = max(0.2, float(interval))
        self.idle_timeout = float(idle_timeout)
        self.watch_seed = watch_seed
        self.quiet = quiet
        self.paused = False

        self._stop_event = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None
        self._log_listeners: List[Callable[[str], None]] = []
        self._mcp_working: set = set()
        self._mcp_lock = threading.Lock()

        secret_dir = self.data_dir
        retention_days = self.cfg.get("audit_retention_days", audit_logger.DEFAULT_RETENTION_DAYS)
        self.audit_logger = audit_logger.AuditLogger(
            data_dir=self.data_dir,
            retention_days=retention_days,
            log_fn=self.log,
        )
        ar_cfg = cfg.get("auto_review") if isinstance(cfg.get("auto_review"), dict) else None
        self.reviewer = auto_reviewer.AutoReviewer(cfg=ar_cfg, secret_dir=secret_dir)
        self.approver = policy_engine.PolicyEngine(
            cfg=self.cfg,
            config_path=config_path,
            auto_reviewer=self.reviewer,
            interactive_cli_fallback=interactive_cli_fallback,
            log_fn=self.log,
            audit_logger=self.audit_logger,
        )
        self.mcp_mgr = mcp_manager.McpManager(
            cfg=self.cfg,
            config_path=config_path,
            secret_dir=secret_dir,
            on_change=self._on_mcp_changed,
            log_fn=self.log,
        )
        self.shell_mgr = interactive_shell.SessionManager(shell=shell_exe, ws_resolver=self.approver.ws_resolver)
        self._mcp_ui_listener: Optional[Callable[[], None]] = None

        # Route module logs through unified emitter
        bridge._QUIET = True
        interactive_shell._QUIET = True
        bridge.log = self.log
        interactive_shell.log = self.log

    def add_log_listener(self, fn: Callable[[str], None]) -> None:
        self._log_listeners.append(fn)

    def log(self, msg: str) -> None:
        if not self.quiet and sys.stdout is not None:
            try:
                print(msg, flush=True)
            except Exception:
                pass
        for fn in list(self._log_listeners):
            try:
                fn(msg)
            except Exception:
                pass

    def toggle_pause(self) -> bool:
        self.paused = not self.paused
        self.log(f"[daemon] {'paused' if self.paused else 'resumed'} workspace polling")
        return self.paused

    def current_workspaces(self) -> List[Path]:
        tasks_root = Path(self.cfg.get("tasks_root") or (Path.home() / ".gemini" / "tasks"))
        accounts = list(self.cfg.get("accounts") or ["*"])
        return list(bridge.discover_workspaces(tasks_root, accounts, self.test_workspace))

    def set_mcp_ui_listener(self, fn: Optional[Callable[[], None]]) -> None:
        self._mcp_ui_listener = fn

    def _on_mcp_changed(self) -> None:
        self.cfg["mcp_servers"] = self.mcp_mgr.export_for_config()
        if self.watch_seed:
            self.refresh_manifests()
        if self._mcp_ui_listener:
            try:
                self._mcp_ui_listener()
            except Exception:
                pass

    def refresh_manifests(self) -> int:
        catalog = self.mcp_mgr.export_catalog_for_manifest()
        workspaces = self.current_workspaces()
        for ws in workspaces:
            try:
                bridge.seed_mcp(ws, force=True, mcp_catalog=catalog)
            except Exception:
                pass
        return len(workspaces)

    def seed_all(self, force: bool = True) -> int:
        catalog = self.mcp_mgr.export_catalog_for_manifest()
        workspaces = self.current_workspaces()
        for ws in workspaces:
            bridge.seed_mcp(ws, force=force, mcp_catalog=catalog)
            interactive_shell.ensure_shell_files(ws, force_protocol=force)
        return len(workspaces)

    def tick_once(self, async_mode: bool = True) -> int:
        if self.paused:
            return 0
        total_handled = 0
        catalog = self.mcp_mgr.export_catalog_for_manifest()
        for ws in self.current_workspaces():
            if self.watch_seed:
                bridge.seed_mcp(ws, force=False, mcp_catalog=catalog)
            interactive_shell.ensure_shell_files(ws, force_protocol=False)

            mcp_cnt = bridge.process_workspace(
                ws,
                self.cfg,
                self.approver,
                self._mcp_working,
                async_dispatch=async_mode,
                working_lock=self._mcp_lock,
                mcp_mgr=self.mcp_mgr,
                audit_log=self.audit_logger,
            )
            shell_handled = interactive_shell.tick_shell(
                ws,
                self.approver,
                self.shell_mgr,
                idle_timeout=self.idle_timeout,
                async_approve=async_mode,
            )
            total_handled += mcp_cnt + (1 if shell_handled else 0)
        return total_handled

    def wait_until_settled(self, timeout_s: float = 30.0) -> None:
        deadline = time.time() + max(1.0, timeout_s)
        while time.time() < deadline and not self._stop_event.is_set():
            busy = False
            for ws in self.current_workspaces():
                sess = self.shell_mgr.peek(ws)
                if (sess is not None and sess.running) or self.shell_mgr.is_approving(ws):
                    busy = True
            if self.approver.get_pending_tickets():
                busy = True
            if not busy:
                break
            time.sleep(0.2)
            self.tick_once(async_mode=False)

    def _watch_loop(self, async_mode: bool = True, stop_after_idle: float = 0.0) -> None:
        self.log(
            f"[daemon] started unified service v{bridge.BRIDGE_VERSION} "
            f"(policy={self.approver.policy}, auto_review={self.reviewer.mode}, shell={self.shell_mgr.shell_exe})"
        )
        last_activity = time.time()
        while not self._stop_event.is_set():
            try:
                handled = self.tick_once(async_mode=async_mode)
            except Exception as exc:
                self.log(f"[daemon] tick error: {exc}")
                handled = 0

            busy = any(s.get("mode") in ("running", "approving") for s in self.shell_mgr.snapshot())
            if handled or busy or self.approver.get_pending_tickets():
                last_activity = time.time()

            if stop_after_idle > 0 and (time.time() - last_activity) >= stop_after_idle:
                self.log(f"[daemon] idle for {stop_after_idle:.0f}s, stopping")
                break
            self._stop_event.wait(self.interval)

    def start_background(self, stop_after_idle: float = 0.0) -> None:
        if self._worker_thread is not None and self._worker_thread.is_alive():
            return
        self._stop_event.clear()
        self._worker_thread = threading.Thread(
            target=self._watch_loop,
            kwargs={"async_mode": True, "stop_after_idle": stop_after_idle},
            daemon=True,
        )
        self._worker_thread.start()

    def run_headless_forever(self, stop_after_idle: float = 0.0) -> None:
        self._stop_event.clear()
        try:
            self._watch_loop(async_mode=True, stop_after_idle=stop_after_idle)
        finally:
            self.stop()

    def stop(self) -> None:
        self._stop_event.set()
        for t in self.approver.get_pending_tickets():
            self.approver.resolve_ticket(t.ticket_id, approved=False, scope="once")
        self.shell_mgr.close_all()
        self.mcp_mgr.close_all()
        if self._worker_thread is not None and self._worker_thread.is_alive():
            if threading.current_thread() is not self._worker_thread:
                self._worker_thread.join(timeout=1.5)


def _ensure_std_streams() -> None:
    """Ensure sys.stdout / sys.stderr exist when running as a windowed single-file EXE."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


def _pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            cp = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return str(pid) in (cp.stdout or "")
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _replace_existing_processes(data_dir: Path, legacy_dir: Optional[Path] = None) -> None:
    """Terminate older GeminiDesktopBridge / daemon.py / bridge.py / interactive_shell.py processes cleanly."""
    my_pid = os.getpid()
    parent_pid = os.getppid()
    no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    pid_dirs = [data_dir]
    if legacy_dir is not None and legacy_dir != data_dir:
        pid_dirs.append(legacy_dir)
    for pdir in pid_dirs:
        pid_file = pdir / PID_FILE_NAME
        if pid_file.is_file():
            try:
                old_pid = int(pid_file.read_text(encoding="utf-8").strip())
                if old_pid not in (my_pid, parent_pid) and _pid_is_alive(old_pid):
                    subprocess.run(
                        ["taskkill", "/PID", str(old_pid), "/T", "/F"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=5,
                        creationflags=no_win,
                    )
            except Exception:
                pass

    if os.name == "nt":
        # Also stop standalone python scripts or older GeminiDesktopBridge.exe instances
        # (excluding both my_pid and parent_pid so PyInstaller --onefile bootloader is never killed)
        ps_script = (
            "Get-CimInstance Win32_Process | Where-Object { "
            f"$_.ProcessId -ne {my_pid} -and $_.ProcessId -ne {parent_pid} -and ("
            "($_.Name -match '^pythonw?\\.exe$' -and $_.CommandLine -match 'interactive_shell\\.py|bridge\\.py|daemon\\.py') -or "
            "($_.Name -match '^(GeminiDesktopBridge|gemini-desktop-bridge)\\.exe$')"
            ") } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
        )
        try:
            subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_script],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=8,
                creationflags=no_win,
            )
        except Exception:
            pass


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Gemini Desktop Bridge Unified Daemon (MCP + ConPTY + Security GUI)")
    p.add_argument("--tasks-root", default=str(Path.home() / ".gemini" / "tasks"))
    p.add_argument("--account", action="append", default=[], help="account dir under tasks-root (repeatable)")
    p.add_argument("--interval", type=float, default=0.6, help="poll interval seconds")
    p.add_argument("--once", action="store_true", help="process pending MCP & shell tasks once and exit")
    p.add_argument("--wait-after-tick", action="store_true", help="with --once: wait until active shell commands finish")
    p.add_argument("--wait-timeout", type=float, default=60.0, help="max seconds --wait-after-tick waits")
    p.add_argument("--stop-after-idle", type=float, default=0.0, help="exit after N seconds of inactivity")
    p.add_argument("--seed", action="store_true", help="(re)write both .mcp and .shell protocol files")
    p.add_argument("--no-watch-seed", action="store_true", help="disable auto-seeding while watching")
    p.add_argument("--no-gui", action="store_true", help="run in headless console mode without Tkinter GUI")
    p.add_argument("--replace", action="store_true", help="stop existing bridge/interactive_shell/daemon instances first")
    p.add_argument("--no-replace", action="store_true", help="do not auto-replace existing instances when running packaged EXE")
    p.add_argument("--policy", choices=["ask", "allow_all", "deny_all", "allowlist"], default=None)
    p.add_argument("--allow-command", action="append", default=[])
    p.add_argument("--extra-root", action="append", default=[])
    p.add_argument("--shell", default="cmd.exe", help="shell executable for persistent sessions (default: cmd.exe)")
    p.add_argument("--idle-timeout", type=float, default=0.0)
    p.add_argument("--config", default="")
    p.add_argument("--test-workspace", default="", help="operate only on this single workspace directory")
    p.add_argument("--quiet", action="store_true")
    return p


def main() -> int:
    _ensure_std_streams()
    args = build_parser().parse_args()
    here = bridge.get_app_dir()
    if args.config:
        config_path = Path(args.config).expanduser().resolve()
        data_dir = config_path.parent
        data_dir.mkdir(parents=True, exist_ok=True)
    elif args.test_workspace:
        data_dir = Path(args.test_workspace).expanduser().resolve() / ".gdb_data"
        data_dir.mkdir(parents=True, exist_ok=True)
        config_path = data_dir / "config.json"
    else:
        data_dir = bridge.ensure_data_dir()
        config_path = data_dir / "config.json"

    should_replace = args.replace or (getattr(sys, "frozen", False) and not args.no_replace and not args.once)
    if should_replace and not args.test_workspace:
        _replace_existing_processes(data_dir, legacy_dir=here)

    loaded_cfg = bridge.load_config(config_path)
    merged: Dict[str, Any] = {
        "tasks_root": args.tasks_root,
        "accounts": ["*"],
        "policy": "ask",
        "allowlist": [],
        "extra_roots": [],
        "audit_retention_days": audit_logger.DEFAULT_RETENTION_DAYS,
        "session_labels": {},
    }
    merged.update(loaded_cfg)

    # Seamlessly upgrade legacy single-user default ['user1'] to auto-discover all users ['*']
    if (not args.account) and merged.get("accounts") == ["user1"] and not merged.get("accounts_explicit"):
        merged["accounts"] = ["*"]
        if config_path and not args.test_workspace:
            try:
                persisted = dict(loaded_cfg)
                persisted["accounts"] = ["*"]
                config_path.write_text(json.dumps(persisted, ensure_ascii=False, indent=2), encoding="utf-8")
            except Exception:
                pass

    if args.policy:
        merged["policy"] = args.policy
    if args.allow_command:
        merged["allowlist"] = list(args.allow_command) + list(merged.get("allowlist", []))
        if "whitelist_rules" in merged and isinstance(merged["whitelist_rules"], list):
            for cmd_prefix in args.allow_command:
                merged["whitelist_rules"].append({"kind": "prefix", "pattern": cmd_prefix, "enabled": True})
    if args.extra_root:
        merged["extra_roots"] = list(args.extra_root) + list(merged.get("extra_roots", []))
    if args.account:
        merged["accounts"] = list(args.account)

    use_gui = (not args.no_gui) and (not args.once)
    service = BridgeDaemonService(
        cfg=merged,
        config_path=config_path if not args.test_workspace else None,
        data_dir=data_dir,
        test_workspace=args.test_workspace or None,
        shell_exe=args.shell,
        interval=args.interval,
        idle_timeout=args.idle_timeout,
        watch_seed=not args.no_watch_seed,
        quiet=args.quiet,
        interactive_cli_fallback=bool(
            (not use_gui) and sys.stdin is not None and hasattr(sys.stdin, "isatty") and sys.stdin.isatty()
        ),
    )

    if args.seed:
        cnt = service.seed_all(force=True)
        if cnt == 0:
            service.log("[daemon] no workspaces found to seed")
            return 1
        service.log(f"[daemon] seeded {cnt} workspace(s)")
        if args.once and not args.wait_after_tick:
            service.stop()
            return 0

    if args.once:
        service.tick_once(async_mode=False)
        if args.wait_after_tick:
            service.wait_until_settled(timeout_s=args.wait_timeout)
        service.stop()
        return 0

    pid_file = data_dir / PID_FILE_NAME
    if not args.test_workspace:
        try:
            pid_file.write_text(str(os.getpid()), encoding="utf-8")
        except OSError:
            pass

    try:
        if use_gui:
            import gui_console

            service.start_background(stop_after_idle=args.stop_after_idle)
            app = gui_console.BridgeConsoleWindow(service)
            app.run()
        else:
            service.run_headless_forever(stop_after_idle=args.stop_after_idle)
    finally:
        service.stop()
        if not args.test_workspace and pid_file.is_file():
            try:
                if pid_file.read_text(encoding="utf-8").strip() == str(os.getpid()):
                    pid_file.unlink()
            except OSError:
                pass
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[daemon] stopped")
        sys.exit(0)
