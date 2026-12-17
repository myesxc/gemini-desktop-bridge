#!/usr/bin/env python3
"""Graphical Guardian Console & Topmost Approval Popup for Gemini Desktop Bridge.

Pure Python standard library (`tkinter` + `ttk`), zero third-party GUI deps.
Provides:
1. Topmost non-blocking Graphical Command Approval Popup (`允许一次` / `本会话允许` /
   `加入白名单` / `拒绝执行`) with risk badges, AI Auto-Review escalation notes,
   DPI-aware minimum sizing, and countdown timer.
2. 6-tab Guardian Daemon Console (`Gemini Desktop Bridge`):
   - 监控与会话 (Active Gemini sessions, connected workspaces, ConPTY terminals, live logs)
   - 待审命令 (Pending approval queue inspector & quick actions)
   - 命令红线 (Built-in + custom Redline rules + interactive Command Sandbox Tester)
   - 命令白名单 (Safe prefix/exact/regex Whitelist rules + Session grants manager)
   - 代我审核 (AI) (Multi-protocol LLM settings, model fetcher, connection test, audit table)
   - MCP 服务 (Dual-protocol stdio + Streamable HTTP MCP config, JSON import, Tool Inspector)
"""

from __future__ import annotations

import ctypes
import json
import os
import queue
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Dict, List, Optional, Tuple

import mcp_manager
import policy_engine
import workspace_resolver

try:
    import winsound
except ImportError:
    winsound = None  # type: ignore


APP_DISPLAY_NAME = "Gemini Desktop Bridge"

SAFE_READONLY_PRESETS = [
    ("prefix", "echo", "只读回显"),
    ("prefix", "cd", "目录查看/切换"),
    ("prefix", "where", "查找可执行文件路径"),
    ("prefix", "whoami", "当前用户查询"),
    ("prefix", "git status", "Git 状态查看"),
    ("prefix", "git diff", "Git 差异查看"),
    ("prefix", "git log", "Git 提交历史"),
    ("prefix", "git branch", "Git 分支列表"),
]

POLICY_LABELS = {
    "ask": "ask (按需审核 / 代审)",
    "allowlist": "allowlist (仅白名单放行)",
    "allow_all": "allow_all (全部放行·红线仍拦截)",
    "deny_all": "deny_all (全部拒绝)",
}
LABEL_TO_POLICY = {v: k for k, v in POLICY_LABELS.items()}

AUTO_REVIEW_LABELS = {
    "off": "off (关闭代审)",
    "strict": "strict (保守模式·仅低风险放行)",
    "balanced": "balanced (平衡模式·常规开发放行)",
}
LABEL_TO_AUTO_REVIEW = {v: k for k, v in AUTO_REVIEW_LABELS.items()}

PROVIDER_DEFAULTS = {
    "openai": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com",
    "gemini": "https://generativelanguage.googleapis.com/v1beta",
}


def enable_high_dpi() -> None:
    if os.name != "nt":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def get_dpi_scale(widget: tk.Misc) -> float:
    try:
        ppi = float(widget.winfo_fpixels("1i"))
        return max(1.0, min(2.5, ppi / 96.0))
    except Exception:
        return 1.0


def build_app_photo_icon(master: tk.Misc) -> Optional[tk.PhotoImage]:
    """Generate a crisp 32x32 Gemini Desktop Bridge emblem icon using pure stdlib Tk."""
    try:
        img = tk.PhotoImage(master=master, width=32, height=32)
        bg = "#1e293b"
        border = "#334155"
        cyan = "#38bdf8"
        emerald = "#34d399"
        white = "#f8fafc"

        # Fill rounded-square base
        img.put(bg, to=(2, 2, 30, 30))
        img.put(border, to=(4, 1, 28, 2))
        img.put(border, to=(4, 30, 28, 31))
        img.put(border, to=(1, 4, 2, 28))
        img.put(border, to=(30, 4, 31, 28))

        # Left & right terminal/bridge pillars + glowing center link bar
        img.put(cyan, to=(6, 9, 10, 23))
        img.put(emerald, to=(22, 9, 26, 23))
        img.put(white, to=(10, 14, 22, 18))

        # Center Gemini diamond spark
        img.put(cyan, to=(14, 11, 18, 21))
        img.put(white, to=(15, 13, 17, 19))
        return img
    except Exception:
        return None


def bind_auto_wrap(label: tk.Widget, pad: int = 24, min_wrap: int = 240) -> None:
    """Dynamically adjust a Label's wraplength whenever its container resizes."""
    def _on_cfg(event) -> None:
        w = max(min_wrap, int(event.width) - pad)
        try:
            label.configure(wraplength=w)
        except Exception:
            pass

    label.bind("<Configure>", _on_cfg, add="+")


class ApprovalPopupWindow:
    """Topmost graphical approval dialog positioned near the bottom-right corner."""

    def __init__(self, root: tk.Tk, engine: policy_engine.PolicyEngine, on_resolved_cb, icon_img=None):
        self.root = root
        self.engine = engine
        self.on_resolved_cb = on_resolved_cb
        self.icon_img = icon_img
        self.win: Optional[tk.Toplevel] = None
        self.current_ticket_id: Optional[str] = None
        self._countdown_lbl: Optional[tk.Label] = None

    def _px(self, val: int) -> int:
        return int(round(val * get_dpi_scale(self.root)))

    @staticmethod
    def _compact_text(text: str, limit: int) -> str:
        s = " ".join(text.split())
        if len(s) <= limit:
            return s
        return s[: max(20, limit - 12)].rstrip() + " ..."

    def _compact_workspace(self, raw_ws: str) -> str:
        if not raw_ws:
            return "(未选定工作区)"
        parts = [p.strip() for p in raw_ws.split(";") if p.strip()]
        if len(parts) <= 2 and len(raw_ws) <= 170:
            return " ; ".join(parts)
        head_two = " ; ".join(parts[:2])
        if len(head_two) > 150:
            head_two = head_two[:147] + "..."
        extra = len(parts) - 2
        return f"{head_two} (共 {len(parts)} 个目录)" if extra > 0 else head_two

    def show_or_refresh(self) -> None:
        tickets = self.engine.get_pending_tickets()
        if not tickets:
            self.close()
            return

        head = tickets[0]
        total = len(tickets)

        if self.win is not None and self.win.winfo_exists():
            if self.current_ticket_id == head.ticket_id:
                self._update_countdown(head, total)
                return
            self.win.destroy()
            self.win = None

        self.current_ticket_id = head.ticket_id
        win = tk.Toplevel(self.root)
        self.win = win
        win.title(f"{APP_DISPLAY_NAME} · 命令安全审批")
        if self.icon_img is not None:
            try:
                win.iconphoto(False, self.icon_img)
            except Exception:
                pass
        win.attributes("-topmost", True)
        win.resizable(True, True)
        win.configure(bg="#0f172a")
        win.protocol("WM_DELETE_WINDOW", lambda: self._decide(head.ticket_id, False, "once"))

        if winsound is not None:
            try:
                winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
            except Exception:
                pass

        outer = tk.Frame(win, bg="#0f172a", padx=self._px(16), pady=self._px(14))
        outer.pack(fill="both", expand=True)
        self._outer_frame = outer

        # 1. Pack BOTTOM action buttons FIRST (side="bottom") so Tkinter ALWAYS reserves
        #    button space before any banner or command text, making button clipping impossible.
        btns = tk.Frame(outer, bg="#0f172a")
        btns.pack(side="bottom", fill="x", pady=(self._px(6), 0))
        self._btns_frame = btns

        tk.Button(
            btns,
            text="✕ 拒绝执行",
            bg="#dc2626",
            fg="#ffffff",
            activebackground="#ef4444",
            activeforeground="#ffffff",
            relief="flat",
            font=("Microsoft YaHei UI", 9, "bold"),
            padx=14,
            pady=6,
            cursor="hand2",
            command=lambda: self._decide(head.ticket_id, False, "once"),
        ).pack(side="right", padx=(self._px(8), 0))

        tk.Button(
            btns,
            text="✓ 允许一次",
            bg="#16a34a",
            fg="#ffffff",
            activebackground="#22c55e",
            activeforeground="#ffffff",
            relief="flat",
            font=("Microsoft YaHei UI", 9, "bold"),
            padx=12,
            pady=6,
            cursor="hand2",
            command=lambda: self._decide(head.ticket_id, True, "once"),
        ).pack(side="left", padx=(0, self._px(8)))

        tk.Button(
            btns,
            text="本会话允许",
            bg="#2563eb",
            fg="#ffffff",
            activebackground="#3b82f6",
            activeforeground="#ffffff",
            relief="flat",
            font=("Microsoft YaHei UI", 9),
            padx=12,
            pady=6,
            cursor="hand2",
            command=lambda: self._decide(head.ticket_id, True, "session"),
        ).pack(side="left", padx=(0, self._px(8)))

        if head.proposal.get("can_persist_prefix") and head.proposal.get("prefix"):
            p_str = head.proposal["prefix"]
            short_p = p_str if len(p_str) <= 18 else (p_str[:16] + "..")
            tk.Button(
                btns,
                text=f"加入白名单 [{short_p}]",
                bg="#334155",
                fg="#f1f5f9",
                activebackground="#475569",
                activeforeground="#ffffff",
                relief="flat",
                font=("Microsoft YaHei UI", 9),
                padx=12,
                pady=6,
                cursor="hand2",
                command=lambda: self._decide(head.ticket_id, True, "always_prefix"),
            ).pack(side="left", padx=(0, self._px(8)))
        elif head.proposal.get("can_persist_exact"):
            tk.Button(
                btns,
                text="精确命令加白",
                bg="#334155",
                fg="#f1f5f9",
                activebackground="#475569",
                activeforeground="#ffffff",
                relief="flat",
                font=("Microsoft YaHei UI", 9),
                padx=12,
                pady=6,
                cursor="hand2",
                command=lambda: self._decide(head.ticket_id, True, "always_exact"),
            ).pack(side="left", padx=(0, self._px(8)))

        # 2. Pack proposal hint right above the bottom buttons
        wrap_labels: List[tk.Label] = []
        init_wrap = self._px(540)
        prop_reason = self._compact_text(str(head.proposal.get("reason", "")), 160)
        prop_lbl = tk.Label(
            outer,
            text=f"规则提示: {prop_reason}",
            bg="#0f172a",
            fg="#94a3b8",
            anchor="w",
            justify="left",
            wraplength=init_wrap,
            font=("Microsoft YaHei UI", 8),
        )
        prop_lbl.pack(side="bottom", fill="x", pady=(self._px(4), self._px(4)))
        bind_auto_wrap(prop_lbl, pad=16)
        wrap_labels.append(prop_lbl)

        # 3. Header row at the top (pack right-aligned countdown FIRST so badge & timer never overlap)
        hdr = tk.Frame(outer, bg="#0f172a")
        hdr.pack(side="top", fill="x", pady=(0, self._px(8)))
        self._hdr_frame = hdr

        self._countdown_lbl = tk.Label(
            hdr,
            text="",
            bg="#0f172a",
            fg="#94a3b8",
            font=("Microsoft YaHei UI", 9),
        )
        self._countdown_lbl.pack(side="right", padx=(self._px(10), 0))
        self._update_countdown(head, total)

        src_label = (
            "交互终端 (.shell)"
            if head.source == "shell"
            else ("外部 MCP 调用 (.mcp)" if head.tool == "mcp_call" else "MCP 内置工具 (.mcp)")
        )
        badge_bg = "#dc2626" if head.high_risk else "#2563eb"
        tk.Label(
            hdr,
            text=f" 待审批 1/{total} · {src_label} ",
            bg=badge_bg,
            fg="#ffffff",
            font=("Microsoft YaHei UI", 9, "bold"),
            padx=8,
            pady=3,
        ).pack(side="left")

        # 4. High-risk banner (compact & auto-wrapped)
        if head.high_risk:
            raw_reasons = "；".join(head.risk_reasons) if head.risk_reasons else "包含敏感或高风险操作特征"
            reasons = self._compact_text(raw_reasons, 180)
            hr_lbl = tk.Label(
                outer,
                text=f"⚠ 高危预警：{reasons}",
                bg="#450a0a",
                fg="#fca5a5",
                anchor="w",
                justify="left",
                wraplength=init_wrap,
                font=("Microsoft YaHei UI", 9, "bold"),
                padx=10,
                pady=5,
            )
            hr_lbl.pack(side="top", fill="x", pady=(0, self._px(6)))
            bind_auto_wrap(hr_lbl, pad=20)
            wrap_labels.append(hr_lbl)

        # 5. AI Auto-Review escalation note (compact & auto-wrapped)
        if head.escalation_note:
            esc_text = self._compact_text(head.escalation_note, 220)
            esc_lbl = tk.Label(
                outer,
                text=esc_text,
                bg="#172554",
                fg="#93c5fd",
                anchor="w",
                justify="left",
                wraplength=init_wrap,
                font=("Microsoft YaHei UI", 9),
                padx=10,
                pady=5,
            )
            esc_lbl.pack(side="top", fill="x", pady=(0, self._px(6)))
            bind_auto_wrap(esc_lbl, pad=20)
            wrap_labels.append(esc_lbl)

        # 6. Session ID & Configured Workspace info
        ws_text = self._compact_workspace(head.display_workspace)
        ws_line = f"会话 ID: {head.session_id}   |   工作区: {ws_text}"
        ws_lbl = tk.Label(
            outer,
            text=ws_line,
            bg="#0f172a",
            fg="#cbd5e1",
            anchor="w",
            wraplength=init_wrap,
            justify="left",
            font=("Consolas", 9),
        )
        ws_lbl.pack(side="top", fill="x", pady=(0, self._px(6)))
        bind_auto_wrap(ws_lbl, pad=16)
        wrap_labels.append(ws_lbl)

        # 7. Scrollable command box packed LAST with expand=True (min 3 lines, grows to fill height)
        cmd_frame = tk.Frame(outer, bg="#020617", highlightbackground="#334155", highlightthickness=1)
        cmd_frame.pack(side="top", fill="both", expand=True, pady=(0, self._px(4)))
        cmd_txt = tk.Text(
            cmd_frame,
            height=3,
            bg="#020617",
            fg="#f8fafc",
            insertbackground="#ffffff",
            font=("Consolas", 10),
            wrap="word",
            relief="flat",
            padx=10,
            pady=8,
        )
        detail_body = head.redacted_command
        if head.display_workspace and head.display_workspace.count(";") >= 2:
            detail_body += f"\n\n# 完整工作区路径:\n# {head.display_workspace}"
        cmd_txt.insert("1.0", detail_body)
        cmd_txt.configure(state="disabled")
        cmd_scroll = ttk.Scrollbar(cmd_frame, orient="vertical", command=cmd_txt.yview)
        cmd_txt.configure(yscrollcommand=cmd_scroll.set)
        cmd_scroll.pack(side="right", fill="y")
        cmd_txt.pack(side="left", fill="both", expand=True)

        # 8. Measure exact required dimensions AFTER populating widgets & enforce dynamic minsize
        win.update_idletasks()
        sw = max(1024, win.winfo_screenwidth())
        sh = max(720, win.winfo_screenheight())

        btns_req_w = btns.winfo_reqwidth() + self._px(44)
        hdr_req_w = hdr.winfo_reqwidth() + self._px(44)
        min_w = min(max(480, sw - 40), max(self._px(540), btns_req_w, hdr_req_w))

        inner_wrap = max(240, min_w - self._px(48))
        for lbl in wrap_labels:
            lbl.configure(wraplength=inner_wrap)
        win.update_idletasks()

        req_h = outer.winfo_reqheight()
        min_h = min(max(320, sh - self._px(80)), max(self._px(350), req_h))
        win.minsize(min_w, min_h)

        width = min(sw - 40, max(min_w, self._px(600)))
        height = min(sh - self._px(80), max(min_h + self._px(64), self._px(450)))
        x = max(20, sw - width - self._px(28))
        y = max(20, sh - height - self._px(72))
        win.geometry(f"{width}x{height}+{x}+{y}")

    def _update_countdown(self, ticket: policy_engine.PendingApprovalTicket, total: int) -> None:
        if self._countdown_lbl is not None and self._countdown_lbl.winfo_exists():
            rem = max(0, int(ticket.expires_at - time.time()))
            self._countdown_lbl.configure(text=f"超时自动拒绝: {rem}s (队列共 {total} 条)")

    def _decide(self, ticket_id: str, approved: bool, scope: str) -> None:
        self.engine.resolve_ticket(ticket_id, approved=approved, scope=scope)
        self.current_ticket_id = None
        if self.win is not None and self.win.winfo_exists():
            self.win.destroy()
        self.win = None
        if self.on_resolved_cb:
            self.on_resolved_cb()
        self.show_or_refresh()

    def close(self) -> None:
        self.current_ticket_id = None
        if self.win is not None and self.win.winfo_exists():
            self.win.destroy()
        self.win = None


class BridgeConsoleWindow:
    """Main 6-tab Guardian Daemon Console for Gemini Desktop Bridge."""

    def __init__(self, daemon_service, root: Optional[tk.Tk] = None):
        enable_high_dpi()
        self.daemon = daemon_service
        self.engine: policy_engine.PolicyEngine = daemon_service.approver
        self.reviewer = daemon_service.reviewer
        self.mcp_mgr: mcp_manager.McpManager = daemon_service.mcp_mgr
        self.root = root or tk.Tk()
        self._dpi_scale = get_dpi_scale(self.root)

        self.root.title(f"{APP_DISPLAY_NAME} · 统一守护控制台 (MCP + ConPTY + 安全审批)")
        self._icon_img = build_app_photo_icon(self.root)
        if self._icon_img is not None:
            try:
                self.root.iconphoto(True, self._icon_img)
            except Exception:
                pass

        self._log_queue: "queue.Queue[str]" = queue.Queue()
        self._dirty_state = True
        self._closing = False
        self._current_mcp_tools: List[Dict[str, Any]] = []

        self.popup = ApprovalPopupWindow(self.root, self.engine, self.mark_dirty, icon_img=self._icon_img)

        # Hook callbacks into engine, reviewer, mcp_mgr, and daemon
        self.engine.set_gui_presenter(lambda _ticket: self.mark_dirty())
        self.engine._on_change = self.mark_dirty
        self.reviewer._on_change = self.mark_dirty
        self.daemon.set_mcp_ui_listener(self.mark_dirty)
        self.daemon.add_log_listener(self.enqueue_log)

        self._setup_styles()
        self._build_ui()
        self._apply_window_geometry_and_minsize()
        self.refresh_all_views()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(150, self._periodic_tick)

    def _px(self, val: int) -> int:
        return int(round(val * self._dpi_scale))

    def _setup_styles(self) -> None:
        style = ttk.Style(self.root)
        for theme in ("vista", "xpnative", "clam"):
            if theme in style.theme_names():
                style.theme_use(theme)
                break
        self.root.configure(bg="#f1f5f9")
        style.configure(".", font=("Microsoft YaHei UI", 9))
        style.configure("TButton", padding=(10, 4), font=("Microsoft YaHei UI", 9))
        style.configure("TLabelframe", padding=8)
        style.configure("TLabelframe.Label", font=("Microsoft YaHei UI", 9, "bold"), foreground="#1e293b")
        style.configure(
            "Treeview",
            rowheight=max(26, self._px(27)),
            font=("Microsoft YaHei UI", 9),
            background="#ffffff",
            fieldbackground="#ffffff",
            foreground="#0f172a",
        )
        style.configure("Treeview.Heading", font=("Microsoft YaHei UI", 9, "bold"), padding=(6, 5))
        style.map(
            "Treeview",
            background=[("selected", "#2563eb")],
            foreground=[("selected", "#ffffff")],
        )
        style.configure("TNotebook.Tab", padding=(14, 7), font=("Microsoft YaHei UI", 9, "bold"))

    def _apply_window_geometry_and_minsize(self) -> None:
        """Compute strict DPI-aware minimum & initial dimensions so header/buttons/columns never clip."""
        # Measure top bar with a realistic maximum-width status badge string first
        sample_status = "● 运行中 · 会话 99 个 · 活跃终端 99 个"
        self.status_var.set(sample_status)
        self.root.update_idletasks()

        sw = max(1024, self.root.winfo_screenwidth())
        sh = max(720, self.root.winfo_screenheight())

        top_req_w = self._top_bar.winfo_reqwidth() + self._px(28)
        nb_req_w = self.nb.winfo_reqwidth() + self._px(24)
        sess_btns_req_w = self._sess_btn_bar.winfo_reqwidth() + self._px(64)
        mcp_btns_req_w = self._mcp_top_bar.winfo_reqwidth() + self._px(64)

        # Ensure enough width for top control bar, 6-tab bar, and 5-column session table on any DPI
        desired_min_w = max(self._px(1040), top_req_w, nb_req_w, sess_btns_req_w, mcp_btns_req_w)
        desired_min_h = max(self._px(580), self.root.winfo_reqheight())

        min_w = min(max(860, sw - self._px(32)), desired_min_w)
        min_h = min(max(560, sh - self._px(72)), desired_min_h)
        self.root.minsize(min_w, min_h)

        init_w = min(sw - self._px(32), max(min_w, self._px(1140)))
        init_h = min(sh - self._px(72), max(min_h, self._px(710)))
        pos_x = max(16, (sw - init_w) // 2)
        pos_y = max(16, (sh - init_h) // 2 - self._px(14))
        self.root.geometry(f"{init_w}x{init_h}+{pos_x}+{pos_y}")

    def _create_scrolled_treeview(
        self,
        parent: tk.Widget,
        columns: Tuple[str, ...],
        height: int,
        expand: bool = False,
        pady: Tuple[int, int] = (0, 6),
    ) -> ttk.Treeview:
        holder = ttk.Frame(parent)
        holder.pack(fill="both" if expand else "x", expand=expand, pady=pady)
        tree = ttk.Treeview(holder, columns=columns, show="headings", height=height)
        vbar = ttk.Scrollbar(holder, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vbar.set)
        vbar.pack(side="right", fill="y")
        tree.pack(side="left", fill="both", expand=True)
        tree.tag_configure("odd", background="#f8fafc")
        tree.tag_configure("even", background="#ffffff")
        return tree

    def enqueue_log(self, msg: str) -> None:
        self._log_queue.put(f"[{time.strftime('%H:%M:%S')}] {msg}")

    def mark_dirty(self) -> None:
        self._dirty_state = True

    def _build_ui(self) -> None:
        # Top control card header (crisp white surface with bottom border)
        header_wrap = tk.Frame(self.root, bg="#ffffff")
        header_wrap.pack(fill="x")

        top = tk.Frame(header_wrap, bg="#ffffff", padx=self._px(14), pady=self._px(9))
        top.pack(fill="x")
        self._top_bar = top

        # Pack right-anchored Pause/Resume button FIRST so Tkinter NEVER clips it on narrow widths!
        self.pause_btn = ttk.Button(top, text="⏸ 暂停监听", width=12, command=self._toggle_pause)
        self.pause_btn.pack(side="right", padx=(self._px(10), 0))

        # Brand badge + live runtime status pill
        brand_pill = tk.Label(
            top,
            text=" GDB ",
            bg="#1e293b",
            fg="#38bdf8",
            font=("Consolas", 9, "bold"),
            padx=5,
            pady=2,
        )
        brand_pill.pack(side="left", padx=(0, self._px(8)))

        self.status_var = tk.StringVar(value="● 守护服务运行中")
        self.status_lbl = tk.Label(
            top,
            textvariable=self.status_var,
            bg="#ecfdf5",
            fg="#047857",
            font=("Microsoft YaHei UI", 9, "bold"),
            padx=10,
            pady=3,
        )
        self.status_lbl.pack(side="left", padx=(0, self._px(14)))

        tk.Frame(top, bg="#e2e8f0", width=1, height=self._px(22)).pack(side="left", padx=(0, self._px(14)))

        tk.Label(top, text="命令审批策略:", bg="#ffffff", fg="#334155", font=("Microsoft YaHei UI", 9)).pack(
            side="left"
        )
        self.policy_var = tk.StringVar(value=POLICY_LABELS.get(self.engine.policy, POLICY_LABELS["ask"]))
        pol_cb = ttk.Combobox(
            top,
            textvariable=self.policy_var,
            values=list(POLICY_LABELS.values()),
            state="readonly",
            width=25,
        )
        pol_cb.pack(side="left", padx=(self._px(5), self._px(14)))
        pol_cb.bind("<<ComboboxSelected>>", self._on_policy_selected)

        tk.Label(top, text="AI 代我审核:", bg="#ffffff", fg="#334155", font=("Microsoft YaHei UI", 9)).pack(
            side="left"
        )
        self.ar_top_var = tk.StringVar(value=AUTO_REVIEW_LABELS.get(self.reviewer.mode, AUTO_REVIEW_LABELS["off"]))
        ar_cb = ttk.Combobox(
            top,
            textvariable=self.ar_top_var,
            values=list(AUTO_REVIEW_LABELS.values()),
            state="readonly",
            width=26,
        )
        ar_cb.pack(side="left", padx=(self._px(5), 0))
        ar_cb.bind("<<ComboboxSelected>>", self._on_top_autoreview_selected)

        tk.Frame(header_wrap, bg="#cbd5e1", height=1).pack(fill="x")

        # Main Notebook
        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True, padx=self._px(10), pady=(self._px(8), self._px(10)))

        self.tab_monitor = ttk.Frame(self.nb, padding=self._px(10))
        self.tab_pending = ttk.Frame(self.nb, padding=self._px(10))
        self.tab_redline = ttk.Frame(self.nb, padding=self._px(10))
        self.tab_whitelist = ttk.Frame(self.nb, padding=self._px(10))
        self.tab_autoreview = ttk.Frame(self.nb, padding=self._px(10))
        self.tab_mcp = ttk.Frame(self.nb, padding=self._px(10))

        self.nb.add(self.tab_monitor, text=" 监控与会话 ")
        self.nb.add(self.tab_pending, text=" 待审命令 (0) ")
        self.nb.add(self.tab_redline, text=" 命令红线 ")
        self.nb.add(self.tab_whitelist, text=" 命令白名单 ")
        self.nb.add(self.tab_autoreview, text=" 代我审核 (AI) ")
        self.nb.add(self.tab_mcp, text=" MCP 服务 ")

        self._build_tab_monitor()
        self._build_tab_pending()
        self._build_tab_redline()
        self._build_tab_whitelist()
        self._build_tab_autoreview()
        self._build_tab_mcp()

    # ---- Tab 1: Monitor & Sessions ----
    def _build_tab_monitor(self) -> None:
        sess_box = ttk.LabelFrame(self.tab_monitor, text="Gemini 会话与选定工作区 / ConPTY 终端状态")
        sess_box.pack(fill="x", pady=(0, self._px(8)))

        cols = ("session_id", "workspace", "shell_mode", "pid", "backend")
        self.sess_tree = self._create_scrolled_treeview(sess_box, cols, height=5, expand=False, pady=(0, 4))
        self.sess_tree.heading("session_id", text="会话 ID")
        self.sess_tree.heading("workspace", text="工作区路径 (来自 Gemini 选定目录)")
        self.sess_tree.heading("shell_mode", text="终端状态")
        self.sess_tree.heading("pid", text="PID")
        self.sess_tree.heading("backend", text="终端后端")

        # Keep metadata columns non-stretching so c_* IDs and status labels NEVER truncate!
        self.sess_tree.column("session_id", width=self._px(190), minwidth=self._px(175), stretch=False)
        self.sess_tree.column("workspace", width=self._px(480), minwidth=self._px(260), stretch=True)
        self.sess_tree.column("shell_mode", width=self._px(145), minwidth=self._px(130), stretch=False, anchor="center")
        self.sess_tree.column("pid", width=self._px(76), minwidth=self._px(64), stretch=False, anchor="center")
        self.sess_tree.column("backend", width=self._px(98), minwidth=self._px(86), stretch=False, anchor="center")
        self.sess_tree.bind("<<TreeviewSelect>>", self._on_session_selected)

        # Full workspace path preview bar for multi-folder sessions
        self.sel_ws_var = tk.StringVar(value="点击上方任意会话行可查看完整绑定工作区路径")
        ws_preview_lbl = tk.Label(
            sess_box,
            textvariable=self.sel_ws_var,
            bg="#f8fafc",
            fg="#475569",
            anchor="w",
            justify="left",
            font=("Consolas", 9),
            padx=8,
            pady=4,
        )
        ws_preview_lbl.pack(fill="x", pady=(0, self._px(6)))
        bind_auto_wrap(ws_preview_lbl, pad=16)

        s_btns = ttk.Frame(sess_box)
        s_btns.pack(fill="x")
        self._sess_btn_bar = s_btns
        ttk.Button(s_btns, text="重新注入全部协议文件 (Seed)", command=self._reseed_all).pack(side="right")
        ttk.Button(s_btns, text="中断选中会话命令 (Ctrl-C)", command=self._interrupt_selected_session).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(s_btns, text="强制重置/重启选中终端", command=self._restart_selected_session).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(s_btns, text="打开选中工作区文件夹", command=self._open_selected_workspace).pack(
            side="left", padx=(0, 6)
        )

        log_box = ttk.LabelFrame(self.tab_monitor, text="实时运行与安全审计日志")
        log_box.pack(fill="both", expand=True)

        log_ctrl = ttk.Frame(log_box)
        log_ctrl.pack(fill="x", pady=(0, 4))
        self.autoscroll_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(log_ctrl, text="自动滚动到底部", variable=self.autoscroll_var).pack(side="left")
        ttk.Button(log_ctrl, text="清空日志", command=self._clear_log).pack(side="right")

        log_holder = tk.Frame(log_box, bg="#0f172a", highlightbackground="#cbd5e1", highlightthickness=1)
        log_holder.pack(fill="both", expand=True)

        self.log_text = tk.Text(
            log_holder,
            bg="#0f172a",
            fg="#e2e8f0",
            font=("Consolas", 9),
            wrap="word",
            relief="flat",
            state="disabled",
            padx=10,
            pady=8,
        )
        scroll = ttk.Scrollbar(log_holder, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.log_text.pack(side="left", fill="both", expand=True)

        self.log_text.tag_config("denied", foreground="#f87171")
        self.log_text.tag_config("approved", foreground="#4ade80")
        self.log_text.tag_config("ai", foreground="#60a5fa")
        self.log_text.tag_config("mcp", foreground="#c084fc")

    # ---- Tab 2: Pending Approvals ----
    def _build_tab_pending(self) -> None:
        intro = ttk.Label(
            self.tab_pending,
            text="当有命令需要人工确认时，系统会自动弹出右下角置顶审批卡片；你也可以在此处统一查看详情并批量裁决。",
        )
        intro.pack(fill="x", anchor="w", pady=(0, 6))
        bind_auto_wrap(intro)

        cols = ("id", "session_id", "source", "risk", "workspace", "command")
        self.pend_tree = self._create_scrolled_treeview(self.tab_pending, cols, height=6, expand=False, pady=(0, 8))
        self.pend_tree.heading("id", text="单号")
        self.pend_tree.heading("session_id", text="会话 ID")
        self.pend_tree.heading("source", text="通道")
        self.pend_tree.heading("risk", text="风险")
        self.pend_tree.heading("workspace", text="工作区路径")
        self.pend_tree.heading("command", text="待审命令")
        self.pend_tree.column("id", width=self._px(110), minwidth=self._px(95), stretch=False)
        self.pend_tree.column("session_id", width=self._px(175), minwidth=self._px(160), stretch=False)
        self.pend_tree.column("source", width=self._px(72), minwidth=self._px(64), stretch=False, anchor="center")
        self.pend_tree.column("risk", width=self._px(72), minwidth=self._px(64), stretch=False, anchor="center")
        self.pend_tree.column("workspace", width=self._px(250), minwidth=self._px(160), stretch=True)
        self.pend_tree.column("command", width=self._px(340), minwidth=self._px(220), stretch=True)
        self.pend_tree.bind("<<TreeviewSelect>>", self._on_pending_selected)

        det_holder = ttk.Frame(self.tab_pending)
        det_holder.pack(fill="both", expand=True, pady=(0, 8))
        self.pend_detail = tk.Text(
            det_holder,
            height=7,
            bg="#f8fafc",
            fg="#0f172a",
            font=("Consolas", 9),
            wrap="word",
            state="disabled",
            padx=8,
            pady=6,
        )
        det_scroll = ttk.Scrollbar(det_holder, orient="vertical", command=self.pend_detail.yview)
        self.pend_detail.configure(yscrollcommand=det_scroll.set)
        det_scroll.pack(side="right", fill="y")
        self.pend_detail.pack(side="left", fill="both", expand=True)

        p_btns = ttk.Frame(self.tab_pending)
        p_btns.pack(fill="x")
        ttk.Button(p_btns, text="✕ 拒绝选中命令", command=lambda: self._resolve_selected_pending(False, "once")).pack(
            side="right"
        )
        ttk.Button(p_btns, text="✓ 允许一次", command=lambda: self._resolve_selected_pending(True, "once")).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(p_btns, text="本会话允许", command=lambda: self._resolve_selected_pending(True, "session")).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(
            p_btns, text="加入前缀白名单", command=lambda: self._resolve_selected_pending(True, "always_prefix")
        ).pack(side="left", padx=(0, 6))
        ttk.Button(p_btns, text="唤起置顶审批弹窗", command=lambda: self.popup.show_or_refresh()).pack(
            side="left", padx=(12, 6)
        )

    # ---- Tab 3: Command Redlines & Sandbox Tester ----
    def _build_tab_redline(self) -> None:
        rl_intro = ttk.Label(
            self.tab_redline,
            text="🛑 命令红线拥有最高拦截优先级：自动穿透 cmd /c、powershell -c/-EncodedCommand 与 ^ 转义，命中后在任何策略（含 allow_all 与代我审核）下均直接硬拦截。",
        )
        rl_intro.pack(fill="x", anchor="w", pady=(0, 6))
        bind_auto_wrap(rl_intro)

        cols = ("status", "type", "name", "pattern")
        self.rl_tree = self._create_scrolled_treeview(self.tab_redline, cols, height=6, expand=True, pady=(0, 6))
        self.rl_tree.heading("status", text="状态")
        self.rl_tree.heading("type", text="类型")
        self.rl_tree.heading("name", text="红线名称")
        self.rl_tree.heading("pattern", text="匹配规则")
        self.rl_tree.column("status", width=self._px(85), minwidth=self._px(75), stretch=False, anchor="center")
        self.rl_tree.column("type", width=self._px(120), minwidth=self._px(105), stretch=False, anchor="center")
        self.rl_tree.column("name", width=self._px(310), minwidth=self._px(200), stretch=True)
        self.rl_tree.column("pattern", width=self._px(450), minwidth=self._px(260), stretch=True)

        rl_act = ttk.Frame(self.tab_redline)
        rl_act.pack(fill="x", pady=(0, 8))
        ttk.Button(rl_act, text="启用 / 禁用选中红线", command=self._toggle_selected_redline).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(rl_act, text="删除自定义红线", command=self._delete_selected_redline).pack(side="left")

        add_box = ttk.LabelFrame(self.tab_redline, text="新增自定义命令红线")
        add_box.pack(fill="x", pady=(0, 8))
        ttk.Button(add_box, text="添加红线", command=self._add_redline).pack(side="right")
        ttk.Label(add_box, text="名称:").pack(side="left")
        self.rl_name_var = tk.StringVar()
        ttk.Entry(add_box, textvariable=self.rl_name_var, width=18).pack(side="left", padx=(4, 10))

        ttk.Label(add_box, text="匹配方式:").pack(side="left")
        self.rl_kind_var = tk.StringVar(value="prefix")
        ttk.Combobox(
            add_box, textvariable=self.rl_kind_var, values=["prefix", "substring", "regex"], state="readonly", width=11
        ).pack(side="left", padx=(4, 10))

        ttk.Label(add_box, text="规则内容:").pack(side="left")
        self.rl_pat_var = tk.StringVar()
        ttk.Entry(add_box, textvariable=self.rl_pat_var, width=32).pack(side="left", padx=(4, 10), fill="x", expand=True)

        # Interactive Command Sandbox Tester
        test_box = ttk.LabelFrame(self.tab_redline, text="规则沙盘测试器（输入任意命令测试拆壳、红线与白名单裁决）")
        test_box.pack(fill="x")
        t_row = ttk.Frame(test_box)
        t_row.pack(fill="x", pady=(0, 4))
        ttk.Button(t_row, text="立即测试裁决", command=self._run_sandbox_test).pack(side="right")
        self.sandbox_cmd_var = tk.StringVar(value='cmd /c "echo ok & f^o^r^m^a^t D:"')
        ttk.Entry(t_row, textvariable=self.sandbox_cmd_var, font=("Consolas", 9)).pack(
            side="left", fill="x", expand=True, padx=(0, 8)
        )

        self.sandbox_res_var = tk.StringVar(value="点击「立即测试裁决」查看结果")
        sandbox_lbl = tk.Label(
            test_box,
            textvariable=self.sandbox_res_var,
            anchor="w",
            justify="left",
            bg="#eff6ff",
            fg="#1d4ed8",
            font=("Microsoft YaHei UI", 9, "bold"),
            padx=8,
            pady=5,
        )
        sandbox_lbl.pack(fill="x")
        bind_auto_wrap(sandbox_lbl, pad=20)

    # ---- Tab 4: Command Whitelist & Session Grants ----
    def _build_tab_whitelist(self) -> None:
        wl_intro = ttk.Label(
            self.tab_whitelist,
            text="✅ 命令白名单采用分段级安全校验：复合命令 (a & b) 必须每一段均命中前缀白名单且不含重定向/命令替换才自动放行，杜绝 `dir & 恶意命令` 绕过。",
        )
        wl_intro.pack(fill="x", anchor="w", pady=(0, 6))
        bind_auto_wrap(wl_intro)

        wl_box = ttk.LabelFrame(self.tab_whitelist, text="永久白名单规则 (持久化于 config.json)")
        wl_box.pack(fill="both", expand=True, pady=(0, 8))

        cols = ("status", "kind", "pattern", "note")
        self.wl_tree = self._create_scrolled_treeview(wl_box, cols, height=6, expand=True, pady=(0, 6))
        self.wl_tree.heading("status", text="状态")
        self.wl_tree.heading("kind", text="匹配类型")
        self.wl_tree.heading("pattern", text="命令前缀 / 精确命令 / 正则")
        self.wl_tree.heading("note", text="备注")
        self.wl_tree.column("status", width=self._px(85), minwidth=self._px(75), stretch=False, anchor="center")
        self.wl_tree.column("kind", width=self._px(105), minwidth=self._px(90), stretch=False, anchor="center")
        self.wl_tree.column("pattern", width=self._px(470), minwidth=self._px(260), stretch=True)
        self.wl_tree.column("note", width=self._px(250), minwidth=self._px(150), stretch=True)

        wl_act = ttk.Frame(wl_box)
        wl_act.pack(fill="x", pady=(0, 6))
        ttk.Button(wl_act, text="一键导入常用只读安全白名单", command=self._import_readonly_presets).pack(
            side="right"
        )
        ttk.Button(wl_act, text="启用 / 禁用选中规则", command=self._toggle_selected_whitelist).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(wl_act, text="删除选中规则", command=self._delete_selected_whitelist).pack(
            side="left", padx=(0, 6)
        )

        wl_add = ttk.Frame(wl_box)
        wl_add.pack(fill="x")
        ttk.Button(wl_add, text="添加白名单", command=self._add_whitelist).pack(side="right")
        ttk.Label(wl_add, text="类型:").pack(side="left")
        self.wl_kind_var = tk.StringVar(value="prefix")
        ttk.Combobox(
            wl_add, textvariable=self.wl_kind_var, values=["prefix", "exact", "regex"], state="readonly", width=10
        ).pack(side="left", padx=(4, 10))

        ttk.Label(wl_add, text="匹配内容:").pack(side="left")
        self.wl_pat_var = tk.StringVar()
        ttk.Entry(wl_add, textvariable=self.wl_pat_var, width=32).pack(side="left", padx=(4, 10), fill="x", expand=True)

        ttk.Label(wl_add, text="备注:").pack(side="left")
        self.wl_note_var = tk.StringVar()
        ttk.Entry(wl_add, textvariable=self.wl_note_var, width=18).pack(side="left", padx=(4, 10))

        sg_box = ttk.LabelFrame(self.tab_whitelist, text="本会话临时放行授权 (守护进程重启后自动失效)")
        sg_box.pack(fill="x")
        ttk.Button(sg_box, text="清空本会话临时授权", command=lambda: self.engine.clear_session_grants()).pack(
            side="right"
        )
        self.sg_list = tk.Listbox(sg_box, height=3, font=("Consolas", 9))
        self.sg_list.pack(side="left", fill="x", expand=True, padx=(0, 8))

    # ---- Tab 5: AI Auto-Review ("代我审核") ----
    def _build_tab_autoreview(self) -> None:
        cfg_box = ttk.LabelFrame(self.tab_autoreview, text="「代我审核」(AI Guardian Reviewer) 设置")
        cfg_box.pack(fill="x", pady=(0, 8))

        r1 = ttk.Frame(cfg_box)
        r1.pack(fill="x", pady=(0, 6))
        ttk.Label(r1, text="审核模式:").pack(side="left")
        self.ar_mode_var = tk.StringVar(value=AUTO_REVIEW_LABELS.get(self.reviewer.mode, AUTO_REVIEW_LABELS["off"]))
        ttk.Combobox(
            r1, textvariable=self.ar_mode_var, values=list(AUTO_REVIEW_LABELS.values()), state="readonly", width=28
        ).pack(side="left", padx=(6, 16))

        ttk.Label(r1, text="接口协议:").pack(side="left")
        self.ar_prov_var = tk.StringVar(value=self.reviewer.provider)
        prov_cb = ttk.Combobox(
            r1, textvariable=self.ar_prov_var, values=["openai", "anthropic", "gemini"], state="readonly", width=12
        )
        prov_cb.pack(side="left", padx=(6, 16))
        prov_cb.bind("<<ComboboxSelected>>", self._on_provider_changed)

        ttk.Label(r1, text="超时(秒):").pack(side="left")
        self.ar_timeout_var = tk.StringVar(value=str(int(self.reviewer.timeout_s)))
        ttk.Entry(r1, textvariable=self.ar_timeout_var, width=6).pack(side="left", padx=(6, 0))

        r2 = ttk.Frame(cfg_box)
        r2.pack(fill="x", pady=(0, 6))
        self.show_key_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            r2,
            text="显示",
            variable=self.show_key_var,
            command=lambda: self.ar_key_entry.configure(show="" if self.show_key_var.get() else "*"),
        ).pack(side="right")
        self.ar_key_var = tk.StringVar(value=self.reviewer._api_key)
        self.ar_key_entry = ttk.Entry(r2, textvariable=self.ar_key_var, width=28, show="*")
        self.ar_key_entry.pack(side="right", padx=(6, 4))
        ttk.Label(r2, text="API Key:").pack(side="right")

        ttk.Label(r2, text="Base URL:").pack(side="left")
        self.ar_url_var = tk.StringVar(value=self.reviewer.base_url)
        ttk.Entry(r2, textvariable=self.ar_url_var, width=36).pack(side="left", padx=(6, 16), fill="x", expand=True)

        r3 = ttk.Frame(cfg_box)
        r3.pack(fill="x", pady=(0, 6))
        ttk.Label(r3, text="审核模型:").pack(side="left")
        self.ar_model_var = tk.StringVar(value=self.reviewer.model)
        self.ar_model_cb = ttk.Combobox(r3, textvariable=self.ar_model_var, width=30)
        self.ar_model_cb.pack(side="left", padx=(6, 8))
        ttk.Button(r3, text="拉取模型列表", command=self._fetch_models_async).pack(side="left", padx=(0, 6))
        ttk.Button(r3, text="测试代审连接", command=self._test_autoreview_async).pack(side="left", padx=(0, 12))
        self.ar_status_var = tk.StringVar(value="安全护栏已开启：高危命令与异常一律自动降级转交人工弹窗")
        ttk.Label(r3, textvariable=self.ar_status_var, foreground="#2563eb").pack(side="left", fill="x", expand=True)

        r4 = ttk.Frame(cfg_box)
        r4.pack(fill="x")
        ttk.Button(r4, text="💾 保存代我审核设置", command=self._save_autoreview_settings).pack(side="right")
        ttk.Label(r4, text="自定义偏好:").pack(side="left", anchor="n", pady=2)
        self.ar_custom_txt = tk.Text(r4, height=2, font=("Microsoft YaHei UI", 9), wrap="word")
        self.ar_custom_txt.insert("1.0", self.reviewer.custom_policy)
        self.ar_custom_txt.pack(side="left", fill="x", expand=True, padx=(6, 10))

        hist_box = ttk.LabelFrame(self.tab_autoreview, text="AI 代我审核流水记录")
        hist_box.pack(fill="both", expand=True)

        h_cols = ("time", "verdict", "risk", "model", "ms", "reason", "command")
        self.ar_tree = self._create_scrolled_treeview(hist_box, h_cols, height=5, expand=True, pady=(0, 4))
        self.ar_tree.heading("time", text="时间")
        self.ar_tree.heading("verdict", text="AI 裁决")
        self.ar_tree.heading("risk", text="风险")
        self.ar_tree.heading("model", text="模型")
        self.ar_tree.heading("ms", text="耗时")
        self.ar_tree.heading("reason", text="审核理由")
        self.ar_tree.heading("command", text="命令摘要")
        self.ar_tree.column("time", width=self._px(76), minwidth=self._px(68), stretch=False, anchor="center")
        self.ar_tree.column("verdict", width=self._px(100), minwidth=self._px(90), stretch=False, anchor="center")
        self.ar_tree.column("risk", width=self._px(68), minwidth=self._px(60), stretch=False, anchor="center")
        self.ar_tree.column("model", width=self._px(130), minwidth=self._px(100), stretch=True)
        self.ar_tree.column("ms", width=self._px(74), minwidth=self._px(64), stretch=False, anchor="center")
        self.ar_tree.column("reason", width=self._px(260), minwidth=self._px(170), stretch=True)
        self.ar_tree.column("command", width=self._px(270), minwidth=self._px(180), stretch=True)

        ttk.Button(hist_box, text="清空代审记录", command=lambda: self.reviewer.clear_history()).pack(anchor="e")

    # ---- Actions & Event Handlers ----

    def _on_policy_selected(self, _ev=None) -> None:
        pol = LABEL_TO_POLICY.get(self.policy_var.get(), "ask")
        self.engine.set_policy(pol)
        self.enqueue_log(f"[ui] 审批策略已切换为: {pol}")

    def _on_top_autoreview_selected(self, _ev=None) -> None:
        mode = LABEL_TO_AUTO_REVIEW.get(self.ar_top_var.get(), "off")
        self.ar_mode_var.set(AUTO_REVIEW_LABELS[mode])
        self.reviewer.update_settings(mode=mode)
        self.engine.save_to_config()
        self.enqueue_log(f"[ui] 代我审核模式已切换为: {mode}")

    def _toggle_pause(self) -> None:
        paused = self.daemon.toggle_pause()
        self.pause_btn.configure(text="▶ 恢复监听" if paused else "⏸ 暂停监听")
        self.mark_dirty()

    def _selected_workspace(self) -> Optional[Path]:
        sel = self.sess_tree.selection()
        if not sel:
            return None
        return Path(sel[0])

    def _on_session_selected(self, _ev=None) -> None:
        ws = self._selected_workspace()
        if not ws:
            return
        sess_id, _ = workspace_resolver.extract_session_info(ws)
        disp_ws = self.engine.ws_resolver.format_display_workspace(ws)
        if disp_ws:
            self.sel_ws_var.set(f"会话 [{sess_id}] 选定工作区: {disp_ws}")
        else:
            self.sel_ws_var.set(f"会话 [{sess_id}] 当前未在 Gemini 桌面端选定工作区目录")

    def _interrupt_selected_session(self) -> None:
        ws = self._selected_workspace()
        if not ws:
            messagebox.showinfo("提示", "请先在列表中选中一个会话")
            return
        sess_id, _ = workspace_resolver.extract_session_info(ws)
        ok = self.daemon.shell_mgr.interrupt_workspace(ws)
        self.enqueue_log(f"[ui] {'已向会话发送中断信号' if ok else '该会话当前没有正在运行的命令'}: {sess_id}")

    def _restart_selected_session(self) -> None:
        ws = self._selected_workspace()
        if not ws:
            messagebox.showinfo("提示", "请先在列表中选中一个会话")
            return
        sess_id, _ = workspace_resolver.extract_session_info(ws)
        self.daemon.shell_mgr.restart_workspace(ws)
        self.enqueue_log(f"[ui] 已重置终端会话: {sess_id}")
        self.mark_dirty()

    def _open_selected_workspace(self) -> None:
        ws = self._selected_workspace()
        if not ws:
            messagebox.showinfo("提示", "请先在列表中选中一个会话")
            return
        sess_id, _ = workspace_resolver.extract_session_info(ws)
        folders = self.engine.ws_resolver.get_configured_folders(ws)
        if not folders:
            messagebox.showinfo("未配置工作区", f"会话 [{sess_id}] 当前未在 Gemini 中选定工作区目录。")
            return
        if hasattr(os, "startfile"):
            for folder in folders:
                if Path(folder).is_dir():
                    os.startfile(folder)
                    break

    def _reseed_all(self) -> None:
        count = self.daemon.seed_all(force=True)
        self.enqueue_log(f"[ui] 已重新写入 {count} 个会话的 .mcp 与 .shell 协议文件")

    def _clear_log(self) -> None:
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    def _on_pending_selected(self, _ev=None) -> None:
        sel = self.pend_tree.selection()
        if not sel:
            return
        tid = sel[0]
        for t in self.engine.get_pending_tickets():
            if t.ticket_id == tid:
                lines = [
                    f"单号: {t.ticket_id} | 会话 ID: {t.session_id} | 来源: {t.source} | 高危标记: {'是' if t.high_risk else '否'}",
                    f"工作区路径: {t.display_workspace or '(未选定工作区)'}",
                ]
                if t.display_workspace:
                    lines.append(f"执行目录: {t.cwd}")
                if t.risk_reasons:
                    lines.append(f"静态风险提示: {'；'.join(t.risk_reasons)}")
                if t.escalation_note:
                    lines.append(t.escalation_note)
                lines.append(f"白名单建议: {t.proposal.get('reason', '')}")
                lines.append(f"\n命令原文:\n{t.redacted_command}")
                self.pend_detail.configure(state="normal")
                self.pend_detail.delete("1.0", "end")
                self.pend_detail.insert("1.0", "\n".join(lines))
                self.pend_detail.configure(state="disabled")
                break

    def _resolve_selected_pending(self, approved: bool, scope: str) -> None:
        sel = self.pend_tree.selection()
        tickets = self.engine.get_pending_tickets()
        tid = sel[0] if sel else (tickets[0].ticket_id if tickets else None)
        if not tid:
            return
        self.engine.resolve_ticket(tid, approved=approved, scope=scope)
        self.popup.show_or_refresh()
        self.mark_dirty()

    def _toggle_selected_redline(self) -> None:
        for rid in self.rl_tree.selection():
            self.engine.toggle_redline(rid)

    def _delete_selected_redline(self) -> None:
        for rid in self.rl_tree.selection():
            ok, msg = self.engine.remove_custom_redline(rid)
            if not ok:
                messagebox.showwarning("无法删除", msg)

    def _add_redline(self) -> None:
        ok, msg = self.engine.add_custom_redline(
            self.rl_kind_var.get(),
            self.rl_pat_var.get(),
            name=self.rl_name_var.get(),
        )
        if not ok:
            messagebox.showwarning("添加失败", msg)
            return
        self.rl_name_var.set("")
        self.rl_pat_var.set("")
        self.enqueue_log(f"[ui] {msg}")

    def _run_sandbox_test(self) -> None:
        cmd = self.sandbox_cmd_var.get().strip()
        if not cmd:
            return
        an = policy_engine.analyze_command(cmd)
        v = self.engine.evaluate_static(cmd)
        segs_str = " | ".join(f"[{s.norm_head}] {s.raw}" for s in an.segments) or "(空)"
        icon = "✅ 静态放行" if v.approved else ("🛑 红线硬拦截" if v.stage == "redline" else "🔶 拦截/需审核")
        self.sandbox_res_var.set(
            f"{icon} · 阶段={v.stage} · 风险={v.risk_level} · 原因: {v.reason}\n拆壳分段 ({len(an.segments)} 段): {segs_str}"
        )

    def _toggle_selected_whitelist(self) -> None:
        for wid in self.wl_tree.selection():
            self.engine.toggle_whitelist_rule(wid)

    def _delete_selected_whitelist(self) -> None:
        for wid in self.wl_tree.selection():
            self.engine.remove_whitelist_rule(wid)

    def _add_whitelist(self) -> None:
        ok, msg = self.engine.add_whitelist_rule(
            self.wl_kind_var.get(),
            self.wl_pat_var.get(),
            note=self.wl_note_var.get(),
        )
        if not ok:
            messagebox.showwarning("白名单安全校验未通过", msg)
            return
        self.wl_pat_var.set("")
        self.wl_note_var.set("")
        self.enqueue_log(f"[ui] {msg}")

    def _import_readonly_presets(self) -> None:
        added = 0
        for kind, pat, note in SAFE_READONLY_PRESETS:
            ok, _ = self.engine.add_whitelist_rule(kind, pat, note=note)
            if ok:
                added += 1
        self.enqueue_log(f"[ui] 已导入/确认 {added} 条常用只读安全白名单")

    def _on_provider_changed(self, _ev=None) -> None:
        prov = self.ar_prov_var.get()
        cur_url = self.ar_url_var.get().strip()
        if not cur_url or cur_url in PROVIDER_DEFAULTS.values():
            self.ar_url_var.set(PROVIDER_DEFAULTS.get(prov, ""))

    def _apply_ar_form_to_reviewer(self) -> None:
        mode = LABEL_TO_AUTO_REVIEW.get(self.ar_mode_var.get(), "off")
        try:
            t_s = float(self.ar_timeout_var.get().strip() or "15")
        except ValueError:
            t_s = 15.0
        custom = self.ar_custom_txt.get("1.0", "end").strip()
        self.reviewer.update_settings(
            mode=mode,
            provider=self.ar_prov_var.get(),
            base_url=self.ar_url_var.get(),
            model=self.ar_model_var.get(),
            api_key=self.ar_key_var.get(),
            timeout_s=t_s,
            custom_policy=custom,
        )
        self.ar_top_var.set(AUTO_REVIEW_LABELS[mode])
        self.engine.save_to_config()

    def _save_autoreview_settings(self) -> None:
        self._apply_ar_form_to_reviewer()
        self.ar_status_var.set("✓ 代我审核配置已保存并立即生效")
        self.enqueue_log(f"[ui] 已保存代我审核配置 (mode={self.reviewer.mode}, model={self.reviewer.model})")

    def _fetch_models_async(self) -> None:
        self._apply_ar_form_to_reviewer()
        self.ar_status_var.set("正在拉取远端模型列表...")

        def _worker() -> None:
            try:
                models = self.reviewer.fetch_models()
                self.root.after(0, lambda: self._on_models_fetched(True, models, ""))
            except Exception as exc:
                self.root.after(0, lambda e=str(exc): self._on_models_fetched(False, [], e))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_models_fetched(self, ok: bool, models: List[str], err: str) -> None:
        if not ok:
            self.ar_status_var.set(f"拉取失败: {err[:80]}")
            return
        self.ar_model_cb["values"] = models
        if models and not self.ar_model_var.get().strip():
            self.ar_model_var.set(models[0])
        self.ar_status_var.set(f"✓ 成功获取 {len(models)} 个可用模型")

    def _test_autoreview_async(self) -> None:
        self._apply_ar_form_to_reviewer()
        self.ar_status_var.set("正在发送测试审核请求 (git status)...")

        def _worker() -> None:
            ok, msg = self.reviewer.test_connection()
            self.root.after(0, lambda: self.ar_status_var.set(("✓ " if ok else "✕ ") + msg[:95]))

        threading.Thread(target=_worker, daemon=True).start()

    # ---- Tab 6: Graphical MCP Configuration & Tool Inspector ----

    def _build_tab_mcp(self) -> None:
        top_bar = ttk.Frame(self.tab_mcp)
        top_bar.pack(fill="x", pady=(0, 6))
        self._mcp_top_bar = top_bar
        ttk.Button(top_bar, text="🗑 删除选中服务", command=self._mcp_delete_selected).pack(side="right")
        ttk.Button(top_bar, text="➕ 新建服务", command=self._mcp_new_form).pack(side="left", padx=(0, 6))
        ttk.Button(top_bar, text="启用 / 禁用", command=self._mcp_toggle_selected).pack(side="left", padx=(0, 6))
        ttk.Button(top_bar, text="⚡ 测试连接 & 刷新工具", command=self._mcp_probe_selected_async).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(top_bar, text="🔄 全部探活", command=self._mcp_probe_all_async).pack(side="left", padx=(0, 12))
        ttk.Button(top_bar, text="📋 粘贴 JSON 导入", command=self._mcp_open_json_import_modal).pack(
            side="left", padx=(0, 6)
        )

        cols = ("status", "id", "transport", "approval", "conn_mode", "probe")
        self.mcp_tree = self._create_scrolled_treeview(self.tab_mcp, cols, height=5, expand=False, pady=(0, 8))
        self.mcp_tree.heading("status", text="状态")
        self.mcp_tree.heading("id", text="服务 ID")
        self.mcp_tree.heading("transport", text="协议")
        self.mcp_tree.heading("approval", text="安全审批")
        self.mcp_tree.heading("conn_mode", text="连接模式")
        self.mcp_tree.heading("probe", text="探活状态 & 可用工具")
        self.mcp_tree.column("status", width=self._px(82), minwidth=self._px(74), stretch=False, anchor="center")
        self.mcp_tree.column("id", width=self._px(165), minwidth=self._px(130), stretch=False)
        self.mcp_tree.column("transport", width=self._px(78), minwidth=self._px(68), stretch=False, anchor="center")
        self.mcp_tree.column("approval", width=self._px(135), minwidth=self._px(115), stretch=False, anchor="center")
        self.mcp_tree.column("conn_mode", width=self._px(130), minwidth=self._px(115), stretch=False, anchor="center")
        self.mcp_tree.column("probe", width=self._px(420), minwidth=self._px(240), stretch=True)
        self.mcp_tree.bind("<<TreeviewSelect>>", self._on_mcp_tree_select)

        split = ttk.PanedWindow(self.tab_mcp, orient="horizontal")
        split.pack(fill="both", expand=True)

        form_box = ttk.LabelFrame(split, text="MCP 服务配置 (保存即热生效并自动同步 manifest.json)")
        insp_box = ttk.LabelFrame(split, text="工具预览与在线试运行沙盘 (Tool Inspector)")
        split.add(form_box, weight=3)
        split.add(insp_box, weight=2)

        # Left form
        f1 = ttk.Frame(form_box)
        f1.pack(fill="x", pady=(0, 5))
        ttk.Label(f1, text="服务 ID:").pack(side="left")
        self.mcp_id_var = tk.StringVar()
        ttk.Entry(f1, textvariable=self.mcp_id_var, width=18).pack(side="left", padx=(4, 10))

        self.mcp_enabled_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(f1, text="启用", variable=self.mcp_enabled_var).pack(side="left", padx=(0, 10))

        ttk.Label(f1, text="协议:").pack(side="left")
        self.mcp_trans_var = tk.StringVar(value="stdio")
        trans_cb = ttk.Combobox(
            f1, textvariable=self.mcp_trans_var, values=["stdio", "http"], state="readonly", width=8
        )
        trans_cb.pack(side="left", padx=(4, 10))
        trans_cb.bind("<<ComboboxSelected>>", lambda _e: self._sync_mcp_transport_frames())

        ttk.Label(f1, text="超时(ms):").pack(side="left")
        self.mcp_timeout_var = tk.StringVar(value="30000")
        ttk.Entry(f1, textvariable=self.mcp_timeout_var, width=8).pack(side="left", padx=(4, 0))

        f2 = ttk.Frame(form_box)
        f2.pack(fill="x", pady=(0, 5))
        ttk.Label(f2, text="安全审批:").pack(side="left")
        self.mcp_appr_var = tk.StringVar(value="trusted (免审直通)")
        ttk.Combobox(
            f2,
            textvariable=self.mcp_appr_var,
            values=["trusted (免审直通)", "ask (接入代审与人工弹窗)"],
            state="readonly",
            width=24,
        ).pack(side="left", padx=(4, 12))

        self.mcp_keepalive_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(f2, text="stdio 常驻连接复用 (Keep-Alive)", variable=self.mcp_keepalive_var).pack(side="left")

        f3 = ttk.Frame(form_box)
        f3.pack(fill="x", pady=(0, 6))
        ttk.Label(f3, text="描述备注:").pack(side="left")
        self.mcp_desc_var = tk.StringVar()
        ttk.Entry(f3, textvariable=self.mcp_desc_var).pack(side="left", fill="x", expand=True, padx=(4, 0))

        # Dynamic transport frames container
        self.mcp_dyn_holder = ttk.Frame(form_box)
        self.mcp_dyn_holder.pack(fill="both", expand=True)

        # Stdio subframe
        self.mcp_stdio_frame = ttk.Frame(self.mcp_dyn_holder)
        sc1 = ttk.Frame(self.mcp_stdio_frame)
        sc1.pack(fill="x", pady=(0, 4))
        ttk.Button(sc1, text="浏览...", width=7, command=self._mcp_browse_cmd).pack(side="right")
        ttk.Label(sc1, text="Command:", width=10).pack(side="left")
        self.mcp_cmd_var = tk.StringVar()
        ttk.Entry(sc1, textvariable=self.mcp_cmd_var, font=("Consolas", 9)).pack(
            side="left", fill="x", expand=True, padx=(4, 6)
        )

        sc2 = ttk.Frame(self.mcp_stdio_frame)
        sc2.pack(fill="x", pady=(0, 4))
        ttk.Button(sc2, text="目录...", width=7, command=self._mcp_browse_cwd).pack(side="right")
        ttk.Label(sc2, text="工作目录:", width=10).pack(side="left")
        self.mcp_cwd_var = tk.StringVar()
        ttk.Entry(sc2, textvariable=self.mcp_cwd_var, font=("Consolas", 9)).pack(
            side="left", fill="x", expand=True, padx=(4, 6)
        )

        ttk.Label(self.mcp_stdio_frame, text="Args 参数 (每行一个参数，无需额外加引号):").pack(anchor="w")
        self.mcp_args_txt = tk.Text(self.mcp_stdio_frame, height=3, font=("Consolas", 9), wrap="none")
        self.mcp_args_txt.pack(fill="x", pady=(2, 4))

        ttk.Label(self.mcp_stdio_frame, text="Env 环境变量 (每行 KEY=VALUE；含 KEY/TOKEN/SECRET 自动加密隔离):").pack(
            anchor="w"
        )
        self.mcp_env_txt = tk.Text(self.mcp_stdio_frame, height=3, font=("Consolas", 9), wrap="none")
        self.mcp_env_txt.pack(fill="both", expand=True, pady=(2, 4))

        # HTTP subframe
        self.mcp_http_frame = ttk.Frame(self.mcp_dyn_holder)
        hc1 = ttk.Frame(self.mcp_http_frame)
        hc1.pack(fill="x", pady=(0, 6))
        ttk.Label(hc1, text="Endpoint URL:", width=12).pack(side="left")
        self.mcp_url_var = tk.StringVar()
        ttk.Entry(hc1, textvariable=self.mcp_url_var, font=("Consolas", 9)).pack(
            side="left", fill="x", expand=True, padx=(4, 0)
        )

        hc2 = ttk.Frame(self.mcp_http_frame)
        hc2.pack(fill="x", pady=(0, 6))
        self.mcp_show_tok_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            hc2,
            text="显示",
            variable=self.mcp_show_tok_var,
            command=lambda: self.mcp_token_entry.configure(show="" if self.mcp_show_tok_var.get() else "*"),
        ).pack(side="right")
        ttk.Label(hc2, text="Bearer Token:", width=12).pack(side="left")
        self.mcp_token_var = tk.StringVar()
        self.mcp_token_entry = ttk.Entry(hc2, textvariable=self.mcp_token_var, show="*", font=("Consolas", 9))
        self.mcp_token_entry.pack(side="left", fill="x", expand=True, padx=(4, 6))

        ttk.Label(self.mcp_http_frame, text="自定义请求头 Headers (每行 Header-Name: Value):").pack(anchor="w")
        self.mcp_headers_txt = tk.Text(self.mcp_http_frame, height=5, font=("Consolas", 9), wrap="none")
        self.mcp_headers_txt.pack(fill="both", expand=True, pady=(2, 4))

        save_row = ttk.Frame(form_box)
        save_row.pack(fill="x", pady=(6, 0))
        ttk.Button(save_row, text="💾 保存并热应用", command=self._mcp_save_form).pack(side="right")
        self.mcp_status_var = tk.StringVar(value="选择上方服务编辑，或点「新建服务」添加")
        ttk.Label(save_row, textvariable=self.mcp_status_var, foreground="#2563eb").pack(
            side="left", fill="x", expand=True
        )

        # Right Tool Inspector
        it1 = ttk.Frame(insp_box)
        it1.pack(fill="x", pady=(0, 4))
        ttk.Button(it1, text="▶ 试运行", command=self._mcp_run_tool_sandbox_async).pack(side="right")
        ttk.Label(it1, text="可用工具:").pack(side="left")
        self.mcp_tool_var = tk.StringVar()
        self.mcp_tool_cb = ttk.Combobox(it1, textvariable=self.mcp_tool_var, state="readonly")
        self.mcp_tool_cb.pack(side="left", fill="x", expand=True, padx=(6, 6))
        self.mcp_tool_cb.bind("<<ComboboxSelected>>", self._on_mcp_tool_selected)

        self.mcp_tool_desc_var = tk.StringVar(value="先对服务执行「测试连接 & 刷新工具」即可在此在线调试")
        mcp_desc_lbl = ttk.Label(insp_box, textvariable=self.mcp_tool_desc_var, foreground="#475569")
        mcp_desc_lbl.pack(fill="x", anchor="w", pady=(0, 4))
        bind_auto_wrap(mcp_desc_lbl, pad=16, min_wrap=180)

        ttk.Label(insp_box, text="调用参数 arguments (JSON):").pack(anchor="w")
        self.mcp_call_args_txt = tk.Text(insp_box, height=5, font=("Consolas", 9), wrap="word")
        self.mcp_call_args_txt.insert("1.0", "{\n}")
        self.mcp_call_args_txt.pack(fill="x", pady=(2, 6))

        ttk.Label(insp_box, text="试运行返回结果:").pack(anchor="w")
        out_holder = tk.Frame(insp_box, bg="#0f172a")
        out_holder.pack(fill="both", expand=True, pady=(2, 0))
        self.mcp_call_out_txt = tk.Text(
            out_holder,
            height=8,
            bg="#0f172a",
            fg="#e2e8f0",
            font=("Consolas", 9),
            wrap="word",
            relief="flat",
            padx=8,
            pady=6,
        )
        out_scroll = ttk.Scrollbar(out_holder, orient="vertical", command=self.mcp_call_out_txt.yview)
        self.mcp_call_out_txt.configure(yscrollcommand=out_scroll.set)
        out_scroll.pack(side="right", fill="y")
        self.mcp_call_out_txt.pack(side="left", fill="both", expand=True)

        self._sync_mcp_transport_frames()

    def _sync_mcp_transport_frames(self) -> None:
        if self.mcp_trans_var.get() == "http":
            self.mcp_stdio_frame.pack_forget()
            self.mcp_http_frame.pack(fill="both", expand=True)
        else:
            self.mcp_http_frame.pack_forget()
            self.mcp_stdio_frame.pack(fill="both", expand=True)

    def _mcp_browse_cmd(self) -> None:
        path = filedialog.askopenfilename(title="选择 MCP 可执行程序或脚本")
        if path:
            self.mcp_cmd_var.set(path)

    def _mcp_browse_cwd(self) -> None:
        path = filedialog.askdirectory(title="选择 MCP 服务工作目录")
        if path:
            self.mcp_cwd_var.set(path)

    def _mcp_new_form(self) -> None:
        self.mcp_tree.selection_remove(*self.mcp_tree.selection())
        self.mcp_id_var.set("")
        self.mcp_enabled_var.set(True)
        self.mcp_trans_var.set("stdio")
        self.mcp_timeout_var.set("30000")
        self.mcp_appr_var.set("trusted (免审直通)")
        self.mcp_keepalive_var.set(True)
        self.mcp_desc_var.set("")
        self.mcp_cmd_var.set("")
        self.mcp_cwd_var.set("")
        self.mcp_args_txt.delete("1.0", "end")
        self.mcp_env_txt.delete("1.0", "end")
        self.mcp_url_var.set("")
        self.mcp_token_var.set("")
        self.mcp_headers_txt.delete("1.0", "end")
        self._sync_mcp_transport_frames()
        self.mcp_status_var.set("已清空表单，请填写新 MCP 服务参数后点保存")

    def _on_mcp_tree_select(self, _ev=None) -> None:
        sel = self.mcp_tree.selection()
        if not sel:
            return
        sid = sel[0]
        full = self.mcp_mgr.get_server_with_secrets_for_edit(sid)
        if not full:
            return
        self.mcp_id_var.set(full["id"])
        self.mcp_enabled_var.set(bool(full.get("enabled", True)))
        self.mcp_trans_var.set(full.get("transport", "stdio"))
        self.mcp_timeout_var.set(str(full.get("timeout_ms", 30000)))
        self.mcp_appr_var.set(
            "ask (接入代审与人工弹窗)" if full.get("approval") == "ask" else "trusted (免审直通)"
        )
        self.mcp_keepalive_var.set(bool(full.get("keep_alive", True)))
        self.mcp_desc_var.set(full.get("description", ""))

        self.mcp_cmd_var.set(full.get("command", ""))
        self.mcp_cwd_var.set(full.get("cwd", ""))
        self.mcp_args_txt.delete("1.0", "end")
        if full.get("args"):
            self.mcp_args_txt.insert("1.0", "\n".join(str(x) for x in full["args"]))
        self.mcp_env_txt.delete("1.0", "end")
        if isinstance(full.get("env"), dict) and full["env"]:
            self.mcp_env_txt.insert("1.0", "\n".join(f"{k}={v}" for k, v in full["env"].items()))

        self.mcp_url_var.set(full.get("url", ""))
        self.mcp_token_var.set(full.get("bearer_token", ""))
        self.mcp_headers_txt.delete("1.0", "end")
        if isinstance(full.get("headers"), dict) and full["headers"]:
            self.mcp_headers_txt.insert("1.0", "\n".join(f"{k}: {v}" for k, v in full["headers"].items()))

        self._sync_mcp_transport_frames()
        self._populate_inspector_for_server(sid)

    def _populate_inspector_for_server(self, server_id: str) -> None:
        snaps = {s["config"]["id"]: s for s in self.mcp_mgr.snapshot()}
        item = snaps.get(server_id)
        tools = (item["runtime"].get("tools") if item else None) or []
        self._current_mcp_tools = list(tools)
        names = [t["name"] for t in tools]
        self.mcp_tool_cb["values"] = names
        if names:
            if self.mcp_tool_var.get() not in names:
                self.mcp_tool_var.set(names[0])
            self._on_mcp_tool_selected()
        else:
            self.mcp_tool_var.set("")
            self.mcp_tool_desc_var.set(f"服务 [{server_id}] 尚未缓存工具列表，请点击上方「测试连接 & 刷新工具」")

    def _on_mcp_tool_selected(self, _ev=None) -> None:
        tname = self.mcp_tool_var.get()
        for t in self._current_mcp_tools:
            if t["name"] == tname:
                schema = t.get("inputSchema") or {}
                props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
                req_fields = schema.get("required") if isinstance(schema.get("required"), list) else []
                desc = t.get("description") or "(无描述)"
                if req_fields:
                    desc += f" | 必填参数: {', '.join(str(x) for x in req_fields)}"
                self.mcp_tool_desc_var.set(desc[:220])
                template: Dict[str, Any] = {}
                for k, p_info in props.items():
                    ptype = p_info.get("type") if isinstance(p_info, dict) else "string"
                    if ptype in ("integer", "number"):
                        template[k] = 0
                    elif ptype == "boolean":
                        template[k] = False
                    elif ptype == "array":
                        template[k] = []
                    elif ptype == "object":
                        template[k] = {}
                    else:
                        template[k] = ""
                self.mcp_call_args_txt.delete("1.0", "end")
                self.mcp_call_args_txt.insert("1.0", json.dumps(template, ensure_ascii=False, indent=2))
                break

    @staticmethod
    def _parse_kv_lines(raw_text: str, sep: str) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for line in raw_text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if sep in s:
                k, v = s.split(sep, 1)
                if k.strip():
                    out[k.strip()] = v.strip()
        return out

    def _mcp_save_form(self) -> None:
        sid = self.mcp_id_var.get().strip()
        trans = self.mcp_trans_var.get().strip()
        appr = "ask" if self.mcp_appr_var.get().startswith("ask") else "trusted"
        try:
            t_ms = int(self.mcp_timeout_var.get().strip() or "30000")
        except ValueError:
            t_ms = 30000

        payload: Dict[str, Any] = {
            "enabled": bool(self.mcp_enabled_var.get()),
            "transport": trans,
            "approval": appr,
            "keep_alive": bool(self.mcp_keepalive_var.get()),
            "timeout_ms": t_ms,
            "description": self.mcp_desc_var.get().strip(),
        }
        bearer: Optional[str] = None
        if trans == "stdio":
            payload["command"] = self.mcp_cmd_var.get().strip()
            payload["cwd"] = self.mcp_cwd_var.get().strip()
            payload["args"] = [x.strip() for x in self.mcp_args_txt.get("1.0", "end").splitlines() if x.strip()]
            payload["env"] = self._parse_kv_lines(self.mcp_env_txt.get("1.0", "end"), "=")
        else:
            payload["url"] = self.mcp_url_var.get().strip()
            payload["headers"] = self._parse_kv_lines(self.mcp_headers_txt.get("1.0", "end"), ":")
            bearer = self.mcp_token_var.get()

        try:
            norm = self.mcp_mgr.upsert_server(sid, payload, bearer_token=bearer, persist=True)
        except Exception as exc:
            messagebox.showerror("保存 MCP 服务失败", str(exc))
            return

        self.mcp_status_var.set(f"✓ 已保存 [{norm['id']}]，正在后台探活并同步 manifest...")
        self.enqueue_log(f"[ui] 已保存 MCP 服务 [{norm['id']}] ({trans}, approval={appr})")
        self.refresh_all_views()
        if norm["id"] in self.mcp_tree.get_children():
            self.mcp_tree.selection_set(norm["id"])
        if norm.get("enabled", True):
            self._probe_server_bg(norm["id"])

    def _probe_server_bg(self, server_id: str) -> None:
        def _worker() -> None:
            res = self.mcp_mgr.probe_server(server_id)
            if res["ok"]:
                msg = f"✓ [{server_id}] 连接成功 ({res['latency_ms']}ms)，发现 {len(res['tools'])} 个工具"
            else:
                msg = f"✕ [{server_id}] 连接失败: {res['error'][:90]}"
            self.enqueue_log(f"[mcp] {msg}")
            self.root.after(0, lambda: self._after_probe_ui(server_id, msg))

        threading.Thread(target=_worker, daemon=True).start()

    def _after_probe_ui(self, server_id: str, status_msg: str) -> None:
        self.mcp_status_var.set(status_msg)
        self.refresh_all_views()
        sel = self.mcp_tree.selection()
        if sel and sel[0] == server_id:
            self._populate_inspector_for_server(server_id)

    def _mcp_toggle_selected(self) -> None:
        for sid in self.mcp_tree.selection():
            self.mcp_mgr.set_enabled(sid)
            self.enqueue_log(f"[ui] 已切换 MCP 服务启停状态: {sid}")

    def _mcp_delete_selected(self) -> None:
        sel = self.mcp_tree.selection()
        if not sel:
            return
        sid = sel[0]
        if not messagebox.askyesno("确认删除", f"确定要删除 MCP 服务 [{sid}] 吗？"):
            return
        self.mcp_mgr.remove_server(sid)
        self.enqueue_log(f"[ui] 已删除 MCP 服务: {sid}")
        self._mcp_new_form()

    def _mcp_probe_selected_async(self) -> None:
        sel = self.mcp_tree.selection()
        sid = sel[0] if sel else self.mcp_id_var.get().strip()
        if not sid:
            messagebox.showinfo("提示", "请先选中一个 MCP 服务")
            return
        self.mcp_status_var.set(f"正在连接探测 [{sid}]...")
        self._probe_server_bg(sid)

    def _mcp_probe_all_async(self) -> None:
        enabled_ids = [s["config"]["id"] for s in self.mcp_mgr.snapshot() if s["config"].get("enabled", True)]
        if not enabled_ids:
            self.mcp_status_var.set("当前没有已启用的 MCP 服务")
            return
        self.mcp_status_var.set(f"正在批量探测 {len(enabled_ids)} 个已启用服务...")
        for sid in enabled_ids:
            self._probe_server_bg(sid)

    def _mcp_open_json_import_modal(self) -> None:
        dlg = tk.Toplevel(self.root)
        dlg.title(f"{APP_DISPLAY_NAME} · 粘贴 JSON 导入 MCP 服务")
        w, h = self._px(620), self._px(420)
        dlg.minsize(self._px(540), self._px(360))
        dlg.geometry(f"{w}x{h}")
        dlg.transient(self.root)
        dlg.grab_set()

        box = ttk.Frame(dlg, padding=self._px(12))
        box.pack(fill="both", expand=True)
        lbl = ttk.Label(
            box,
            text='支持直接粘贴 Claude Desktop / Cursor 标准 `{"mcpServers": {...}}` 或单服务 JSON 配置片段：',
        )
        lbl.pack(fill="x", anchor="w", pady=(0, 6))
        bind_auto_wrap(lbl)

        txt = tk.Text(box, height=14, font=("Consolas", 9), wrap="word")
        txt.insert(
            "1.0",
            '{\n  "mcpServers": {\n    "demo-server": {\n      "command": "npx",\n      "args": ["-y", "@modelcontextprotocol/server-memory"]\n    }\n  }\n}',
        )
        txt.pack(fill="both", expand=True, pady=(0, 10))

        def _do_import() -> None:
            raw = txt.get("1.0", "end").strip()
            try:
                cnt, ids = self.mcp_mgr.import_json_snippet(raw, persist=True)
            except Exception as exc:
                messagebox.showerror("导入失败", str(exc), parent=dlg)
                return
            self.enqueue_log(f"[ui] 通过 JSON 成功导入 {cnt} 个 MCP 服务: {', '.join(ids)}")
            self.mcp_status_var.set(f"✓ 成功导入 {cnt} 个服务 ({', '.join(ids)})，正在后台探活...")
            dlg.destroy()
            self.refresh_all_views()
            for sid in ids:
                self._probe_server_bg(sid)

        b_row = ttk.Frame(box)
        b_row.pack(fill="x")
        ttk.Button(b_row, text="取消", command=dlg.destroy).pack(side="right")
        ttk.Button(b_row, text="✓ 解析并导入", command=_do_import).pack(side="right", padx=(0, 8))

    def _mcp_run_tool_sandbox_async(self) -> None:
        sel = self.mcp_tree.selection()
        sid = sel[0] if sel else self.mcp_id_var.get().strip()
        tname = self.mcp_tool_var.get().strip()
        if not sid or not tname:
            messagebox.showinfo("提示", "请先选中服务并选择一个已探测到的工具")
            return
        raw_args = self.mcp_call_args_txt.get("1.0", "end").strip() or "{}"
        try:
            args_obj = json.loads(raw_args)
            if not isinstance(args_obj, dict):
                raise ValueError("参数必须是 JSON 对象 {...}")
        except Exception as exc:
            messagebox.showerror("参数 JSON 错误", str(exc))
            return

        self.mcp_call_out_txt.delete("1.0", "end")
        self.mcp_call_out_txt.insert("1.0", f"正在调用 {sid} -> {tname} ...")

        def _worker() -> None:
            started = time.perf_counter()
            try:
                res = self.mcp_mgr.call_tool(sid, tname, args_obj)
                ms = int((time.perf_counter() - started) * 1000)
                pretty = f"// 调用成功 ({ms}ms)\n" + json.dumps(res, ensure_ascii=False, indent=2)
            except Exception as exc:
                ms = int((time.perf_counter() - started) * 1000)
                pretty = f"// 调用失败 ({ms}ms)\n{exc}"
            self.root.after(
                0, lambda p=pretty: (self.mcp_call_out_txt.delete("1.0", "end"), self.mcp_call_out_txt.insert("1.0", p))
            )

        threading.Thread(target=_worker, daemon=True).start()

    # ---- Periodic UI Sync ----

    def _periodic_tick(self) -> None:
        if self._closing:
            return
        drained = 0
        while drained < 80:
            try:
                line = self._log_queue.get_nowait()
            except queue.Empty:
                break
            drained += 1
            self.log_text.configure(state="normal")
            tag = ""
            if "denied" in line or "红线" in line or "拦截" in line or "失败" in line:
                tag = "denied"
            elif "auto-approved" in line or "代我审核" in line:
                tag = "ai"
            elif "[mcp]" in line:
                tag = "mcp"
            elif "exec " in line or "handled " in line or "连接成功" in line:
                tag = "approved"
            if tag:
                self.log_text.insert("end", line + "\n", tag)
            else:
                self.log_text.insert("end", line + "\n")
            self.log_text.configure(state="disabled")
            if self.autoscroll_var.get():
                self.log_text.see("end")

        self.popup.show_or_refresh()
        if self._dirty_state or int(time.time() * 2) % 4 == 0:
            self._dirty_state = False
            self.refresh_all_views()

        self.root.after(250, self._periodic_tick)

    def refresh_all_views(self) -> None:
        # 1. Top bar
        ws_list = self.daemon.current_workspaces()
        sess_map = {s["workspace"]: s for s in self.daemon.shell_mgr.snapshot()}
        active_cnt = sum(1 for s in sess_map.values() if s.get("alive"))
        if self.daemon.paused:
            self.status_var.set(f"⏸ 已暂停监听 · 会话 {len(ws_list)} 个")
            self.status_lbl.configure(bg="#fef3c7", fg="#b45309")
        else:
            self.status_var.set(f"● 运行中 · 会话 {len(ws_list)} 个 · 活跃终端 {active_cnt} 个")
            self.status_lbl.configure(bg="#ecfdf5", fg="#047857")

        pol_lbl = POLICY_LABELS.get(self.engine.policy, POLICY_LABELS["ask"])
        if self.policy_var.get() != pol_lbl:
            self.policy_var.set(pol_lbl)
        ar_lbl = AUTO_REVIEW_LABELS.get(self.reviewer.mode, AUTO_REVIEW_LABELS["off"])
        if self.ar_top_var.get() != ar_lbl:
            self.ar_top_var.set(ar_lbl)

        # 2. Sessions table
        selected_ws = self._selected_workspace()
        for item in self.sess_tree.get_children():
            self.sess_tree.delete(item)
        for idx, ws in enumerate(ws_list):
            ws_s = str(ws)
            sess_id, _ = workspace_resolver.extract_session_info(ws)
            disp_ws = self.engine.ws_resolver.format_display_workspace(ws)
            info = sess_map.get(ws_s)
            row_tag = "odd" if idx % 2 else "even"
            self.sess_tree.insert(
                "",
                "end",
                iid=ws_s,
                tags=(row_tag,),
                values=(
                    sess_id,
                    disp_ws,
                    info["mode"] if info else "idle (按需唤醒)",
                    info["pid"] or "-" if info else "-",
                    info["backend"] or "-" if info else "-",
                ),
            )
            if selected_ws and str(selected_ws) == ws_s:
                self.sess_tree.selection_set(ws_s)
        if self.sess_tree.selection():
            self._on_session_selected()

        # 3. Pending tickets
        tickets = self.engine.get_pending_tickets()
        self.nb.tab(self.tab_pending, text=f" 待审命令 ({len(tickets)}) ")
        existing_sel = self.pend_tree.selection()
        for item in self.pend_tree.get_children():
            self.pend_tree.delete(item)
        for idx, t in enumerate(tickets):
            self.pend_tree.insert(
                "",
                "end",
                iid=t.ticket_id,
                tags=("odd" if idx % 2 else "even",),
                values=(
                    t.ticket_id,
                    t.session_id,
                    t.source,
                    "高危" if t.high_risk else "常规",
                    t.display_workspace,
                    t.redacted_command[:100],
                ),
            )
        if existing_sel and existing_sel[0] in {t.ticket_id for t in tickets}:
            self.pend_tree.selection_set(existing_sel[0])

        # 4. Redlines
        rl_sel = set(self.rl_tree.selection())
        for item in self.rl_tree.get_children():
            self.rl_tree.delete(item)
        for idx, r in enumerate(self.engine.redline_rules):
            pat_disp = r.get("pattern") or f"{r.get('argv0') or r.get('argv0_list')}  /{r.get('args_regex', '')}/"
            kind_disp = "内置硬红线" if r.get("builtin") else f"自定义 ({r.get('kind')})"
            self.rl_tree.insert(
                "",
                "end",
                iid=r["id"],
                tags=("odd" if idx % 2 else "even",),
                values=(
                    "已启用" if r.get("enabled", True) else "已禁用",
                    kind_disp,
                    r.get("name", ""),
                    pat_disp,
                ),
            )
            if r["id"] in rl_sel:
                self.rl_tree.selection_add(r["id"])

        # 5. Whitelist & Session Grants
        wl_sel = set(self.wl_tree.selection())
        for item in self.wl_tree.get_children():
            self.wl_tree.delete(item)
        for idx, r in enumerate(self.engine.whitelist_rules):
            self.wl_tree.insert(
                "",
                "end",
                iid=r["id"],
                tags=("odd" if idx % 2 else "even",),
                values=(
                    "已启用" if r.get("enabled", True) else "已禁用",
                    r["kind"],
                    r["pattern"],
                    r.get("note", ""),
                ),
            )
            if r["id"] in wl_sel:
                self.wl_tree.selection_add(r["id"])

        self.sg_list.delete(0, "end")
        for g in self.engine.session_grants.values():
            self.sg_list.insert("end", f"{g['label']}  ->  {g['pattern']}")

        # 6. Auto-Review audit history
        for item in self.ar_tree.get_children():
            self.ar_tree.delete(item)
        for idx, h in enumerate(self.reviewer.get_history()):
            v_disp = {"approve": "✓ 自动放行", "deny": "✕ 自动拒绝", "escalate": "↗ 转交人工"}.get(
                h["verdict"], h["verdict"]
            )
            self.ar_tree.insert(
                "",
                "end",
                tags=("odd" if idx % 2 else "even",),
                values=(
                    h["time"],
                    v_disp,
                    h["risk"],
                    h["model"],
                    f"{h['elapsed_ms']}ms",
                    h["reason"],
                    h["command"],
                ),
            )

        # 7. MCP servers table
        mcp_snaps = self.mcp_mgr.snapshot()
        self.nb.tab(self.tab_mcp, text=f" MCP 服务 ({len(mcp_snaps)}) ")
        mcp_sel = set(self.mcp_tree.selection())
        for item in self.mcp_tree.get_children():
            self.mcp_tree.delete(item)
        for idx, s in enumerate(mcp_snaps):
            cfg_s = s["config"]
            rt_s = s["runtime"]
            sid = cfg_s["id"]
            st_txt = "✓ 已启用" if cfg_s.get("enabled", True) else "⏸ 已禁用"
            appr_txt = "ask (需审)" if cfg_s.get("approval") == "ask" else "trusted (免审)"
            if cfg_s["transport"] == "http":
                conn_txt = "Streamable HTTP"
            else:
                conn_txt = (
                    ("常驻 (已连接)" if s["connected"] else "常驻 (按需唤醒)")
                    if cfg_s.get("keep_alive", True)
                    else "单次短连"
                )
            rt_state = rt_s.get("status", "idle")
            if rt_state == "ready":
                t_names = ", ".join(t["name"] for t in (rt_s.get("tools") or [])[:4])
                probe_txt = f"就绪 · {len(rt_s.get('tools') or [])} 个工具 ({rt_s.get('latency_ms', 0)}ms): {t_names}"
            elif rt_state == "error":
                probe_txt = f"错误: {rt_s.get('error', '')[:60]}"
            elif rt_state == "disabled":
                probe_txt = "已禁用"
            else:
                probe_txt = "未探测 (点击测试连接获取工具)"
            self.mcp_tree.insert(
                "",
                "end",
                iid=sid,
                tags=("odd" if idx % 2 else "even",),
                values=(st_txt, sid, cfg_s["transport"], appr_txt, conn_txt, probe_txt),
            )
            if sid in mcp_sel:
                self.mcp_tree.selection_add(sid)

    def _on_close(self) -> None:
        self._closing = True
        self.popup.close()
        self.daemon.stop()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()
