#!/usr/bin/env python3
"""Graphical Guardian Console & Topmost Approval Popup for Gemini Desktop Bridge.

Pure Python standard library (`tkinter` + `ttk`), zero third-party GUI deps.
Supports bilingual display (`zh` / `en`) automatically following the OS UI language.
Provides:
1. Topmost non-blocking Graphical Command Approval Popup (`Allow Once` / `Allow Session` /
   `Whitelist` / `Deny`) with bottom-anchored buttons, risk badges, AI Auto-Review
   escalation notes, DPI-aware minimum sizing, and countdown timer.
2. 6-tab Guardian Daemon Console (`Gemini Desktop Bridge`) with author & GitHub footer.
"""

from __future__ import annotations

import ctypes
import json
import os
import queue
import threading
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Dict, List, Optional, Tuple

import bridge
import i18n
import mcp_manager
import policy_engine
import tray_icon
import workspace_resolver

try:
    import winsound
except ImportError:
    winsound = None  # type: ignore


APP_DISPLAY_NAME = "Gemini Desktop Bridge"

SAFE_READONLY_PRESET_KEYS = [
    ("prefix", "echo", "preset_echo"),
    ("prefix", "cd", "preset_cd"),
    ("prefix", "where", "preset_where"),
    ("prefix", "whoami", "preset_whoami"),
    ("prefix", "git status", "preset_git_status"),
    ("prefix", "git diff", "preset_git_diff"),
    ("prefix", "git log", "preset_git_log"),
    ("prefix", "git branch", "preset_git_branch"),
]

PROVIDER_DEFAULTS = {
    "openai": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com",
    "gemini": "https://generativelanguage.googleapis.com/v1beta",
}


def get_policy_labels(lang: str) -> Dict[str, str]:
    return {
        "ask": i18n.tr(lang, "pol_ask"),
        "allowlist": i18n.tr(lang, "pol_allowlist"),
        "allow_all": i18n.tr(lang, "pol_allow_all"),
        "deny_all": i18n.tr(lang, "pol_deny_all"),
    }


def get_auto_review_labels(lang: str) -> Dict[str, str]:
    return {
        "off": i18n.tr(lang, "ar_off"),
        "strict": i18n.tr(lang, "ar_strict"),
        "balanced": i18n.tr(lang, "ar_balanced"),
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

        img.put(bg, to=(2, 2, 30, 30))
        img.put(border, to=(4, 1, 28, 2))
        img.put(border, to=(4, 30, 28, 31))
        img.put(border, to=(1, 4, 2, 28))
        img.put(border, to=(30, 4, 31, 28))

        img.put(cyan, to=(6, 9, 10, 23))
        img.put(emerald, to=(22, 9, 26, 23))
        img.put(white, to=(10, 14, 22, 18))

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

    def __init__(self, root: tk.Tk, engine: policy_engine.PolicyEngine, on_resolved_cb, icon_img=None, lang_getter=None):
        self.root = root
        self.engine = engine
        self.on_resolved_cb = on_resolved_cb
        self.icon_img = icon_img
        self._lang_getter = lang_getter or (lambda: i18n.detect_system_language())
        self.win: Optional[tk.Toplevel] = None
        self.current_ticket_id: Optional[str] = None
        self._countdown_lbl: Optional[tk.Label] = None
        self._outer_frame: Optional[tk.Frame] = None
        self._btns_frame: Optional[tk.Frame] = None
        self._hdr_frame: Optional[tk.Frame] = None

    @property
    def lang(self) -> str:
        return self._lang_getter()

    def _t(self, key: str, **kwargs: Any) -> str:
        return i18n.tr(self.lang, key, **kwargs)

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
            return self._t("ws_none")
        parts = [p.strip() for p in raw_ws.split(";") if p.strip()]
        if len(parts) <= 2 and len(raw_ws) <= 170:
            return " ; ".join(parts)
        head_two = " ; ".join(parts[:2])
        if len(head_two) > 150:
            head_two = head_two[:147] + "..."
        extra = len(parts) - 2
        return self._t("pop_ws_more", head=head_two, n=len(parts)) if extra > 0 else head_two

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
        win.title(self._t("win_title_popup", app=APP_DISPLAY_NAME))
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
            text=self._t("pop_btn_deny"),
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
            text=self._t("btn_allow_once"),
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
            text=self._t("btn_allow_session"),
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
                text=self._t("pop_btn_wl_prefix", p=short_p),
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
                text=self._t("pop_btn_wl_exact"),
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
        raw_prop = i18n.localize_engine_text(str(head.proposal.get("reason", "")), self.lang)
        prop_reason = self._compact_text(raw_prop, 160)
        prop_lbl = tk.Label(
            outer,
            text=self._t("pop_prop_line", reason=prop_reason),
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
            self._t("pop_src_shell")
            if head.source == "shell"
            else (self._t("pop_src_mcp_ext") if head.tool == "mcp_call" else self._t("pop_src_mcp_builtin"))
        )
        badge_bg = "#dc2626" if head.high_risk else "#2563eb"
        tk.Label(
            hdr,
            text=self._t("pop_badge", total=total, src=src_label),
            bg=badge_bg,
            fg="#ffffff",
            font=("Microsoft YaHei UI", 9, "bold"),
            padx=8,
            pady=3,
        ).pack(side="left")

        # 4. High-risk banner (compact & auto-wrapped)
        if head.high_risk:
            sep = "; " if self.lang == "en" else "；"
            loc_reasons = [i18n.localize_engine_text(r, self.lang) for r in (head.risk_reasons or [])]
            raw_reasons = sep.join(loc_reasons) if loc_reasons else self._t("pop_hr_default")
            reasons = self._compact_text(raw_reasons, 180)
            hr_lbl = tk.Label(
                outer,
                text=self._t("pop_hr_banner", reasons=reasons),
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
        ws_line = self._t("pop_ws_line", sid=head.session_id, ws=ws_text)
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
            detail_body += f"\n\n{self._t('pop_full_ws_comment')}\n# {head.display_workspace}"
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
        win.deiconify()
        win.lift()

    def _update_countdown(self, ticket: policy_engine.PendingApprovalTicket, total: int) -> None:
        if self._countdown_lbl is not None and self._countdown_lbl.winfo_exists():
            rem = max(0, int(ticket.expires_at - time.time()))
            self._countdown_lbl.configure(text=self._t("pop_countdown", rem=rem, total=total))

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

    def __init__(
        self,
        daemon_service,
        root: Optional[tk.Tk] = None,
        lang: Optional[str] = None,
        enable_tray: Optional[bool] = None,
    ):
        enable_high_dpi()
        self.daemon = daemon_service
        self.engine: policy_engine.PolicyEngine = daemon_service.approver
        self.reviewer = daemon_service.reviewer
        self.mcp_mgr: mcp_manager.McpManager = daemon_service.mcp_mgr
        owns_root = root is None
        self.root = root or tk.Tk()
        self._dpi_scale = get_dpi_scale(self.root)

        cfg_dict = daemon_service.cfg if isinstance(daemon_service.cfg, dict) else {}
        cfg_lang = cfg_dict.get("language")
        explicit_lang = lang or (cfg_lang if cfg_lang and str(cfg_lang).lower() != "auto" else None)
        self._follow_system_lang = explicit_lang is None
        self.lang = i18n.detect_system_language(explicit_lang)
        self._policy_labels = get_policy_labels(self.lang)
        self._label_to_policy = {v: k for k, v in self._policy_labels.items()}
        self._ar_labels = get_auto_review_labels(self.lang)
        self._label_to_ar = {v: k for k, v in self._ar_labels.items()}

        raw_close = str(cfg_dict.get("close_action") or "ask").strip().lower()
        self.close_action = raw_close if raw_close in ("ask", "minimize", "exit") else "ask"
        self._in_tray = False
        self._shown_tray_balloon = False
        self._close_dlg: Optional[tk.Toplevel] = None
        self._close_remember_var: Optional[tk.BooleanVar] = None

        self.root.title(self._t("win_title_main", app=APP_DISPLAY_NAME, ver=bridge.BRIDGE_VERSION))
        self._icon_img = build_app_photo_icon(self.root)
        if self._icon_img is not None:
            try:
                self.root.iconphoto(True, self._icon_img)
            except Exception:
                pass

        self._log_queue: "queue.Queue[str]" = queue.Queue()
        self._ui_queue: "queue.Queue[Callable[[], None]]" = queue.Queue()
        self._dirty_state = True
        self._closing = False
        self._current_mcp_tools: List[Dict[str, Any]] = []
        self._ui_containers: List[tk.Widget] = []

        self.popup = ApprovalPopupWindow(
            self.root,
            self.engine,
            self.mark_dirty,
            icon_img=self._icon_img,
            lang_getter=lambda: self.lang,
        )

        self.tray: Optional[tray_icon.SystemTrayIcon] = None
        use_tray = owns_root if enable_tray is None else bool(enable_tray)
        if use_tray and os.name == "nt":
            self.tray = tray_icon.SystemTrayIcon(
                tooltip_getter=self._build_tray_tooltip,
                menu_labels_getter=self._build_tray_menu_labels,
                on_open=lambda: self._post_ui(self.restore_from_tray),
                on_toggle_pause=lambda: self._post_ui(self._toggle_pause),
                on_reset_close_pref=lambda: self._post_ui(self.reset_close_preference),
                on_exit=lambda: self._post_ui(self.quit_app),
            )
            self.tray.start()

        # Hook callbacks into engine, reviewer, mcp_mgr, audit_logger, and daemon
        self._audit_dirty = True
        self._audit_entries: List[Dict[str, Any]] = []
        self.engine.set_gui_presenter(lambda _ticket: self.mark_dirty())
        self.engine._on_change = self.mark_dirty
        self.reviewer._on_change = self.mark_dirty
        self.daemon.set_mcp_ui_listener(self.mark_dirty)
        if getattr(self.daemon, "audit_logger", None) is not None:
            self.daemon.audit_logger.set_on_entry(self._on_audit_entry_added)
        self.daemon.add_log_listener(self.enqueue_log)

        self._setup_styles()
        self._build_ui()
        self._apply_window_geometry_and_minsize(initial=True)
        self.refresh_all_views()

        self.root.protocol("WM_DELETE_WINDOW", self._on_window_close_button)
        self.root.bind("<Unmap>", self._on_root_unmap, add="+")
        self.root.after(150, self._periodic_tick)

    def _t(self, key: str, **kwargs: Any) -> str:
        return i18n.tr(self.lang, key, **kwargs)

    def _px(self, val: int) -> int:
        return int(round(val * self._dpi_scale))

    def set_language(self, new_lang: str) -> None:
        """Dynamically switch UI language (e.g. when OS display language changes)."""
        norm = "zh" if str(new_lang).lower().startswith("zh") else "en"
        if norm == self.lang:
            return
        saved_logs = ""
        if hasattr(self, "log_text") and self.log_text.winfo_exists():
            saved_logs = self.log_text.get("1.0", "end-1c")
        active_tab = 0
        if hasattr(self, "nb") and self.nb.winfo_exists():
            try:
                active_tab = self.nb.index(self.nb.select())
            except Exception:
                active_tab = 0

        self.lang = norm
        self._policy_labels = get_policy_labels(self.lang)
        self._label_to_policy = {v: k for k, v in self._policy_labels.items()}
        self._ar_labels = get_auto_review_labels(self.lang)
        self._label_to_ar = {v: k for k, v in self._ar_labels.items()}
        self.root.title(self._t("win_title_main", app=APP_DISPLAY_NAME, ver=bridge.BRIDGE_VERSION))

        for w in self._ui_containers:
            if w.winfo_exists():
                w.destroy()
        self._ui_containers.clear()

        self._build_ui()
        if saved_logs:
            self.log_text.configure(state="normal")
            self.log_text.insert("1.0", saved_logs + "\n")
            self.log_text.configure(state="disabled")
        try:
            self.nb.select(active_tab)
        except Exception:
            pass
        self._apply_window_geometry_and_minsize(initial=False)
        self.popup.close()
        self.popup.show_or_refresh()
        self.refresh_all_views()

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

    def _apply_window_geometry_and_minsize(self, initial: bool = True) -> None:
        """Compute strict DPI-aware minimum & initial dimensions so header/footer/buttons/columns never clip."""
        self.status_var.set(self._t("sample_status"))
        self.root.update_idletasks()

        sw = max(1024, self.root.winfo_screenwidth())
        sh = max(720, self.root.winfo_screenheight())

        top_req_w = self._top_bar.winfo_reqwidth() + self._px(28)
        foot_req_w = self._footer_bar.winfo_reqwidth() + self._px(28)
        nb_req_w = self.nb.winfo_reqwidth() + self._px(24)
        sess_btns_req_w = self._sess_btn_bar.winfo_reqwidth() + self._px(64)
        mcp_btns_req_w = self._mcp_top_bar.winfo_reqwidth() + self._px(64)

        desired_min_w = max(self._px(1040), top_req_w, foot_req_w, nb_req_w, sess_btns_req_w, mcp_btns_req_w)
        desired_min_h = max(self._px(595), self.root.winfo_reqheight())

        min_w = min(max(860, sw - self._px(32)), desired_min_w)
        min_h = min(max(560, sh - self._px(72)), desired_min_h)
        self.root.minsize(min_w, min_h)

        if initial:
            init_w = min(sw - self._px(32), max(min_w, self._px(1140)))
            init_h = min(sh - self._px(72), max(min_h, self._px(720)))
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

    def _on_audit_entry_added(self, _category: str, _record: Dict[str, Any]) -> None:
        self._audit_dirty = True
        self._dirty_state = True

    @staticmethod
    def _open_project_repo(_ev=None) -> None:
        try:
            webbrowser.open(i18n.PROJECT_GITHUB_URL)
        except Exception:
            pass

    def _build_ui(self) -> None:
        # 1. Top control card header
        header_wrap = tk.Frame(self.root, bg="#ffffff")
        header_wrap.pack(side="top", fill="x")
        self._ui_containers.append(header_wrap)

        top = tk.Frame(header_wrap, bg="#ffffff", padx=self._px(14), pady=self._px(9))
        top.pack(fill="x")
        self._top_bar = top

        # Pack right-anchored Pause/Resume button FIRST so Tkinter NEVER clips it
        pause_txt = self._t("btn_resume") if self.daemon.paused else self._t("btn_pause")
        self.pause_btn = ttk.Button(top, text=pause_txt, width=12, command=self._toggle_pause)
        self.pause_btn.pack(side="right", padx=(self._px(10), 0))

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

        self.status_var = tk.StringVar(value="")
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

        tk.Label(top, text=self._t("lbl_policy"), bg="#ffffff", fg="#334155", font=("Microsoft YaHei UI", 9)).pack(
            side="left"
        )
        self.policy_var = tk.StringVar(value=self._policy_labels.get(self.engine.policy, self._policy_labels["ask"]))
        pol_cb = ttk.Combobox(
            top,
            textvariable=self.policy_var,
            values=list(self._policy_labels.values()),
            state="readonly",
            width=26,
        )
        pol_cb.pack(side="left", padx=(self._px(5), self._px(14)))
        pol_cb.bind("<<ComboboxSelected>>", self._on_policy_selected)

        tk.Label(
            top, text=self._t("lbl_autoreview_top"), bg="#ffffff", fg="#334155", font=("Microsoft YaHei UI", 9)
        ).pack(side="left")
        self.ar_top_var = tk.StringVar(value=self._ar_labels.get(self.reviewer.mode, self._ar_labels["off"]))
        ar_cb = ttk.Combobox(
            top,
            textvariable=self.ar_top_var,
            values=list(self._ar_labels.values()),
            state="readonly",
            width=26,
        )
        ar_cb.pack(side="left", padx=(self._px(5), 0))
        ar_cb.bind("<<ComboboxSelected>>", self._on_top_autoreview_selected)

        tk.Frame(header_wrap, bg="#cbd5e1", height=1).pack(fill="x")

        # 2. Bottom Footer Bar (packed side="bottom" BEFORE Notebook so it is permanently anchored)
        footer_wrap = tk.Frame(self.root, bg="#ffffff")
        footer_wrap.pack(side="bottom", fill="x")
        self._ui_containers.append(footer_wrap)

        tk.Frame(footer_wrap, bg="#cbd5e1", height=1).pack(fill="x")
        footer = tk.Frame(footer_wrap, bg="#ffffff", padx=self._px(14), pady=self._px(5))
        footer.pack(fill="x")
        self._footer_bar = footer

        self.footer_link_lbl = tk.Label(
            footer,
            text=self._t("footer_repo_link", url=i18n.PROJECT_GITHUB_URL),
            bg="#ffffff",
            fg="#2563eb",
            font=("Microsoft YaHei UI", 8, "underline"),
            cursor="hand2",
        )
        self.footer_link_lbl.pack(side="right")
        self.footer_link_lbl.bind("<Button-1>", self._open_project_repo)
        self.footer_link_lbl.bind("<Enter>", lambda _e: self.footer_link_lbl.configure(fg="#1d4ed8"))
        self.footer_link_lbl.bind("<Leave>", lambda _e: self.footer_link_lbl.configure(fg="#2563eb"))

        self.footer_author_lbl = tk.Label(
            footer,
            text=self._t(
                "footer_author",
                app=APP_DISPLAY_NAME,
                ver=bridge.BRIDGE_VERSION,
                author=i18n.AUTHOR_GITHUB_NAME,
            ),
            bg="#ffffff",
            fg="#475569",
            font=("Microsoft YaHei UI", 8),
            cursor="hand2",
        )
        self.footer_author_lbl.pack(side="left")
        self.footer_author_lbl.bind("<Button-1>", self._open_project_repo)

        self.footer_close_pref_btn = tk.Button(
            footer,
            text="",
            bg="#eff6ff",
            fg="#1d4ed8",
            activebackground="#dbeafe",
            activeforeground="#1e40af",
            relief="groove",
            bd=1,
            font=("Microsoft YaHei UI", 8, "bold"),
            padx=8,
            pady=1,
            cursor="hand2",
            command=self.reset_close_preference,
        )
        self.footer_close_pref_lbl = self.footer_close_pref_btn

        # 3. Main Notebook
        self.nb = ttk.Notebook(self.root)
        self.nb.pack(side="top", fill="both", expand=True, padx=self._px(10), pady=(self._px(8), self._px(8)))
        self._ui_containers.append(self.nb)

        self.tab_monitor = ttk.Frame(self.nb, padding=self._px(10))
        self.tab_pending = ttk.Frame(self.nb, padding=self._px(10))
        self.tab_redline = ttk.Frame(self.nb, padding=self._px(10))
        self.tab_whitelist = ttk.Frame(self.nb, padding=self._px(10))
        self.tab_autoreview = ttk.Frame(self.nb, padding=self._px(10))
        self.tab_mcp = ttk.Frame(self.nb, padding=self._px(10))
        self.tab_audit = ttk.Frame(self.nb, padding=self._px(10))

        self.nb.add(self.tab_monitor, text=self._t("tab_monitor"))
        self.nb.add(self.tab_pending, text=self._t("tab_pending", n=0))
        self.nb.add(self.tab_redline, text=self._t("tab_redline"))
        self.nb.add(self.tab_whitelist, text=self._t("tab_whitelist"))
        self.nb.add(self.tab_autoreview, text=self._t("tab_autoreview"))
        self.nb.add(self.tab_mcp, text=self._t("tab_mcp_init"))
        self.nb.add(self.tab_audit, text=self._t("tab_audit"))

        self._build_tab_monitor()
        self._build_tab_pending()
        self._build_tab_redline()
        self._build_tab_whitelist()
        self._build_tab_autoreview()
        self._build_tab_mcp()
        self._build_tab_audit()

    # ---- Tab 1: Monitor & Sessions ----
    def _build_tab_monitor(self) -> None:
        sess_box = ttk.LabelFrame(self.tab_monitor, text=self._t("lf_sessions"))
        sess_box.pack(fill="x", pady=(0, self._px(8)))

        s_search_bar = ttk.Frame(sess_box)
        s_search_bar.pack(fill="x", pady=(0, 4))
        ttk.Label(s_search_bar, text=self._t("lbl_sess_search")).pack(side="left", padx=(0, 6))
        self.sess_search_var = tk.StringVar()
        self.sess_search_entry = ttk.Entry(s_search_bar, textvariable=self.sess_search_var, width=32)
        self.sess_search_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        ttk.Button(
            s_search_bar,
            text=self._t("btn_clear_search"),
            width=7,
            command=lambda: self.sess_search_var.set(""),
        ).pack(side="left")
        self.sess_search_var.trace_add("write", lambda *_: self.mark_dirty())

        cols = ("account", "session_id", "session_name", "workspace", "shell_mode", "pid", "backend")
        self.sess_tree = self._create_scrolled_treeview(sess_box, cols, height=5, expand=False, pady=(0, 4))
        self.sess_tree.heading("account", text=self._t("col_account"))
        self.sess_tree.heading("session_id", text=self._t("col_session_id"))
        self.sess_tree.heading("session_name", text=self._t("col_session_name"))
        self.sess_tree.heading("workspace", text=self._t("col_workspace_from_gemini"))
        self.sess_tree.heading("shell_mode", text=self._t("col_shell_mode"))
        self.sess_tree.heading("pid", text=self._t("col_pid"))
        self.sess_tree.heading("backend", text=self._t("col_backend"))

        self.sess_tree.column("account", width=self._px(72), minwidth=self._px(64), stretch=False, anchor="center")
        self.sess_tree.column("session_id", width=self._px(172), minwidth=self._px(158), stretch=False)
        self.sess_tree.column("session_name", width=self._px(175), minwidth=self._px(120), stretch=False)
        self.sess_tree.column("workspace", width=self._px(340), minwidth=self._px(210), stretch=True)
        self.sess_tree.column("shell_mode", width=self._px(128), minwidth=self._px(115), stretch=False, anchor="center")
        self.sess_tree.column("pid", width=self._px(66), minwidth=self._px(56), stretch=False, anchor="center")
        self.sess_tree.column("backend", width=self._px(88), minwidth=self._px(78), stretch=False, anchor="center")
        self.sess_tree.bind("<<TreeviewSelect>>", self._on_session_selected)
        self.sess_tree.bind("<Double-1>", lambda _ev: self._edit_selected_session_labels())

        self.sel_ws_var = tk.StringVar(value=self._t("ws_preview_hint"))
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
        ttk.Button(s_btns, text=self._t("btn_reseed"), command=self._reseed_all).pack(side="right")
        ttk.Button(s_btns, text=self._t("btn_interrupt"), command=self._interrupt_selected_session).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(s_btns, text=self._t("btn_restart_term"), command=self._restart_selected_session).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(s_btns, text=self._t("btn_open_ws"), command=self._open_selected_workspace).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(s_btns, text=self._t("btn_edit_names"), command=self._edit_selected_session_labels).pack(
            side="left", padx=(0, 6)
        )

        log_box = ttk.LabelFrame(self.tab_monitor, text=self._t("lf_logs"))
        log_box.pack(fill="both", expand=True)

        log_ctrl = ttk.Frame(log_box)
        log_ctrl.pack(fill="x", pady=(0, 4))
        self.autoscroll_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(log_ctrl, text=self._t("chk_autoscroll"), variable=self.autoscroll_var).pack(side="left")
        ttk.Button(log_ctrl, text=self._t("btn_clear_log"), command=self._clear_log).pack(side="right")
        self.btn_reset_close_pref = ttk.Button(
            log_ctrl, text=self._t("btn_reset_close_pref"), command=self.reset_close_preference
        )
        self.btn_reset_close_pref.pack(side="right", padx=(0, 6))
        self._refresh_footer_close_badge()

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
        intro = ttk.Label(self.tab_pending, text=self._t("pend_intro"))
        intro.pack(fill="x", anchor="w", pady=(0, 6))
        bind_auto_wrap(intro)

        cols = ("id", "session_id", "source", "risk", "workspace", "command")
        self.pend_tree = self._create_scrolled_treeview(self.tab_pending, cols, height=6, expand=False, pady=(0, 8))
        self.pend_tree.heading("id", text=self._t("col_ticket_id"))
        self.pend_tree.heading("session_id", text=self._t("col_session_id"))
        self.pend_tree.heading("source", text=self._t("col_source"))
        self.pend_tree.heading("risk", text=self._t("col_risk"))
        self.pend_tree.heading("workspace", text=self._t("col_workspace"))
        self.pend_tree.heading("command", text=self._t("col_command"))
        self.pend_tree.column("id", width=self._px(110), minwidth=self._px(95), stretch=False)
        self.pend_tree.column("session_id", width=self._px(175), minwidth=self._px(160), stretch=False)
        self.pend_tree.column("source", width=self._px(76), minwidth=self._px(68), stretch=False, anchor="center")
        self.pend_tree.column("risk", width=self._px(76), minwidth=self._px(68), stretch=False, anchor="center")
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
        ttk.Button(
            p_btns, text=self._t("btn_deny_selected"), command=lambda: self._resolve_selected_pending(False, "once")
        ).pack(side="right")
        ttk.Button(
            p_btns, text=self._t("btn_allow_once"), command=lambda: self._resolve_selected_pending(True, "once")
        ).pack(side="left", padx=(0, 6))
        ttk.Button(
            p_btns, text=self._t("btn_allow_session"), command=lambda: self._resolve_selected_pending(True, "session")
        ).pack(side="left", padx=(0, 6))
        ttk.Button(
            p_btns,
            text=self._t("btn_add_prefix_wl"),
            command=lambda: self._resolve_selected_pending(True, "always_prefix"),
        ).pack(side="left", padx=(0, 6))
        ttk.Button(p_btns, text=self._t("btn_show_popup"), command=lambda: self.popup.show_or_refresh()).pack(
            side="left", padx=(12, 6)
        )

    # ---- Tab 3: Command Redlines & Sandbox Tester ----
    def _build_tab_redline(self) -> None:
        rl_intro = ttk.Label(self.tab_redline, text=self._t("rl_intro"))
        rl_intro.pack(fill="x", anchor="w", pady=(0, 6))
        bind_auto_wrap(rl_intro)

        cols = ("status", "type", "name", "pattern")
        self.rl_tree = self._create_scrolled_treeview(self.tab_redline, cols, height=6, expand=True, pady=(0, 6))
        self.rl_tree.heading("status", text=self._t("col_status"))
        self.rl_tree.heading("type", text=self._t("col_type"))
        self.rl_tree.heading("name", text=self._t("col_rl_name"))
        self.rl_tree.heading("pattern", text=self._t("col_pattern"))
        self.rl_tree.column("status", width=self._px(90), minwidth=self._px(78), stretch=False, anchor="center")
        self.rl_tree.column("type", width=self._px(120), minwidth=self._px(105), stretch=False, anchor="center")
        self.rl_tree.column("name", width=self._px(310), minwidth=self._px(200), stretch=True)
        self.rl_tree.column("pattern", width=self._px(450), minwidth=self._px(260), stretch=True)

        rl_act = ttk.Frame(self.tab_redline)
        rl_act.pack(fill="x", pady=(0, 8))
        ttk.Button(rl_act, text=self._t("btn_toggle_rl"), command=self._toggle_selected_redline).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(rl_act, text=self._t("btn_del_rl"), command=self._delete_selected_redline).pack(side="left")

        add_box = ttk.LabelFrame(self.tab_redline, text=self._t("lf_add_rl"))
        add_box.pack(fill="x", pady=(0, 8))
        ttk.Button(add_box, text=self._t("btn_add_rl"), command=self._add_redline).pack(side="right")
        ttk.Label(add_box, text=self._t("lbl_name")).pack(side="left")
        self.rl_name_var = tk.StringVar()
        ttk.Entry(add_box, textvariable=self.rl_name_var, width=18).pack(side="left", padx=(4, 10))

        ttk.Label(add_box, text=self._t("lbl_match_kind")).pack(side="left")
        self.rl_kind_var = tk.StringVar(value="prefix")
        ttk.Combobox(
            add_box, textvariable=self.rl_kind_var, values=["prefix", "substring", "regex"], state="readonly", width=11
        ).pack(side="left", padx=(4, 10))

        ttk.Label(add_box, text=self._t("lbl_rule_pat")).pack(side="left")
        self.rl_pat_var = tk.StringVar()
        ttk.Entry(add_box, textvariable=self.rl_pat_var, width=32).pack(side="left", padx=(4, 10), fill="x", expand=True)

        test_box = ttk.LabelFrame(self.tab_redline, text=self._t("lf_sandbox"))
        test_box.pack(fill="x")
        t_row = ttk.Frame(test_box)
        t_row.pack(fill="x", pady=(0, 4))
        ttk.Button(t_row, text=self._t("btn_run_sandbox"), command=self._run_sandbox_test).pack(side="right")
        self.sandbox_cmd_var = tk.StringVar(value='cmd /c "echo ok & f^o^r^m^a^t D:"')
        ttk.Entry(t_row, textvariable=self.sandbox_cmd_var, font=("Consolas", 9)).pack(
            side="left", fill="x", expand=True, padx=(0, 8)
        )

        self.sandbox_res_var = tk.StringVar(value=self._t("sandbox_init"))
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
        wl_intro = ttk.Label(self.tab_whitelist, text=self._t("wl_intro"))
        wl_intro.pack(fill="x", anchor="w", pady=(0, 6))
        bind_auto_wrap(wl_intro)

        wl_box = ttk.LabelFrame(self.tab_whitelist, text=self._t("lf_wl"))
        wl_box.pack(fill="both", expand=True, pady=(0, 8))

        cols = ("status", "kind", "pattern", "note")
        self.wl_tree = self._create_scrolled_treeview(wl_box, cols, height=6, expand=True, pady=(0, 6))
        self.wl_tree.heading("status", text=self._t("col_status"))
        self.wl_tree.heading("kind", text=self._t("col_match_type"))
        self.wl_tree.heading("pattern", text=self._t("col_wl_pattern"))
        self.wl_tree.heading("note", text=self._t("col_note"))
        self.wl_tree.column("status", width=self._px(90), minwidth=self._px(78), stretch=False, anchor="center")
        self.wl_tree.column("kind", width=self._px(105), minwidth=self._px(90), stretch=False, anchor="center")
        self.wl_tree.column("pattern", width=self._px(470), minwidth=self._px(260), stretch=True)
        self.wl_tree.column("note", width=self._px(250), minwidth=self._px(150), stretch=True)

        wl_act = ttk.Frame(wl_box)
        wl_act.pack(fill="x", pady=(0, 6))
        ttk.Button(wl_act, text=self._t("btn_import_presets"), command=self._import_readonly_presets).pack(
            side="right"
        )
        ttk.Button(wl_act, text=self._t("btn_toggle_wl"), command=self._toggle_selected_whitelist).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(wl_act, text=self._t("btn_del_wl"), command=self._delete_selected_whitelist).pack(
            side="left", padx=(0, 6)
        )

        wl_add = ttk.Frame(wl_box)
        wl_add.pack(fill="x")
        ttk.Button(wl_add, text=self._t("btn_add_wl"), command=self._add_whitelist).pack(side="right")
        ttk.Label(wl_add, text=self._t("lbl_type_short")).pack(side="left")
        self.wl_kind_var = tk.StringVar(value="prefix")
        ttk.Combobox(
            wl_add, textvariable=self.wl_kind_var, values=["prefix", "exact", "regex"], state="readonly", width=10
        ).pack(side="left", padx=(4, 10))

        ttk.Label(wl_add, text=self._t("lbl_match_content")).pack(side="left")
        self.wl_pat_var = tk.StringVar()
        ttk.Entry(wl_add, textvariable=self.wl_pat_var, width=32).pack(side="left", padx=(4, 10), fill="x", expand=True)

        ttk.Label(wl_add, text=self._t("lbl_note")).pack(side="left")
        self.wl_note_var = tk.StringVar()
        ttk.Entry(wl_add, textvariable=self.wl_note_var, width=18).pack(side="left", padx=(4, 10))

        sg_box = ttk.LabelFrame(self.tab_whitelist, text=self._t("lf_session_grants"))
        sg_box.pack(fill="x")
        ttk.Button(sg_box, text=self._t("btn_clear_grants"), command=lambda: self.engine.clear_session_grants()).pack(
            side="right"
        )
        self.sg_list = tk.Listbox(sg_box, height=3, font=("Consolas", 9))
        self.sg_list.pack(side="left", fill="x", expand=True, padx=(0, 8))

    # ---- Tab 5: AI Auto-Review ----
    def _build_tab_autoreview(self) -> None:
        cfg_box = ttk.LabelFrame(self.tab_autoreview, text=self._t("lf_ar_cfg"))
        cfg_box.pack(fill="x", pady=(0, 8))

        r1 = ttk.Frame(cfg_box)
        r1.pack(fill="x", pady=(0, 6))
        ttk.Label(r1, text=self._t("lbl_ar_mode")).pack(side="left")
        self.ar_mode_var = tk.StringVar(value=self._ar_labels.get(self.reviewer.mode, self._ar_labels["off"]))
        ttk.Combobox(
            r1, textvariable=self.ar_mode_var, values=list(self._ar_labels.values()), state="readonly", width=28
        ).pack(side="left", padx=(6, 16))

        ttk.Label(r1, text=self._t("lbl_ar_proto")).pack(side="left")
        self.ar_prov_var = tk.StringVar(value=self.reviewer.provider)
        prov_cb = ttk.Combobox(
            r1, textvariable=self.ar_prov_var, values=["openai", "anthropic", "gemini"], state="readonly", width=12
        )
        prov_cb.pack(side="left", padx=(6, 16))
        prov_cb.bind("<<ComboboxSelected>>", self._on_provider_changed)

        ttk.Label(r1, text=self._t("lbl_ar_timeout")).pack(side="left")
        self.ar_timeout_var = tk.StringVar(value=str(int(self.reviewer.timeout_s)))
        ttk.Entry(r1, textvariable=self.ar_timeout_var, width=6).pack(side="left", padx=(6, 0))

        r2 = ttk.Frame(cfg_box)
        r2.pack(fill="x", pady=(0, 6))
        self.show_key_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            r2,
            text=self._t("chk_show"),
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
        ttk.Label(r3, text=self._t("lbl_ar_model")).pack(side="left")
        self.ar_model_var = tk.StringVar(value=self.reviewer.model)
        self.ar_model_cb = ttk.Combobox(r3, textvariable=self.ar_model_var, width=30)
        self.ar_model_cb.pack(side="left", padx=(6, 8))
        ttk.Button(r3, text=self._t("btn_fetch_models"), command=self._fetch_models_async).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(r3, text=self._t("btn_test_ar"), command=self._test_autoreview_async).pack(
            side="left", padx=(0, 12)
        )
        self.ar_status_var = tk.StringVar(value=self._t("ar_guard_hint"))
        ttk.Label(r3, textvariable=self.ar_status_var, foreground="#2563eb").pack(side="left", fill="x", expand=True)

        r4 = ttk.Frame(cfg_box)
        r4.pack(fill="x")
        ttk.Button(r4, text=self._t("btn_save_ar"), command=self._save_autoreview_settings).pack(side="right")
        ttk.Label(r4, text=self._t("lbl_custom_pref")).pack(side="left", anchor="n", pady=2)
        self.ar_custom_txt = tk.Text(r4, height=2, font=("Microsoft YaHei UI", 9), wrap="word")
        self.ar_custom_txt.insert("1.0", self.reviewer.custom_policy)
        self.ar_custom_txt.pack(side="left", fill="x", expand=True, padx=(6, 10))

        hist_box = ttk.LabelFrame(self.tab_autoreview, text=self._t("lf_ar_hist"))
        hist_box.pack(fill="both", expand=True)

        h_cols = ("time", "verdict", "risk", "model", "ms", "reason", "command")
        self.ar_tree = self._create_scrolled_treeview(hist_box, h_cols, height=5, expand=True, pady=(0, 4))
        self.ar_tree.heading("time", text=self._t("col_time"))
        self.ar_tree.heading("verdict", text=self._t("col_verdict"))
        self.ar_tree.heading("risk", text=self._t("col_risk"))
        self.ar_tree.heading("model", text=self._t("col_model"))
        self.ar_tree.heading("ms", text=self._t("col_ms"))
        self.ar_tree.heading("reason", text=self._t("col_reason"))
        self.ar_tree.heading("command", text=self._t("col_cmd_sum"))
        self.ar_tree.column("time", width=self._px(76), minwidth=self._px(68), stretch=False, anchor="center")
        self.ar_tree.column("verdict", width=self._px(110), minwidth=self._px(95), stretch=False, anchor="center")
        self.ar_tree.column("risk", width=self._px(68), minwidth=self._px(60), stretch=False, anchor="center")
        self.ar_tree.column("model", width=self._px(130), minwidth=self._px(100), stretch=True)
        self.ar_tree.column("ms", width=self._px(74), minwidth=self._px(64), stretch=False, anchor="center")
        self.ar_tree.column("reason", width=self._px(260), minwidth=self._px(170), stretch=True)
        self.ar_tree.column("command", width=self._px(270), minwidth=self._px(180), stretch=True)

        ttk.Button(hist_box, text=self._t("btn_clear_ar"), command=lambda: self.reviewer.clear_history()).pack(
            anchor="e"
        )

    # ---- Actions & Event Handlers ----

    def _on_policy_selected(self, _ev=None) -> None:
        pol = self._label_to_policy.get(self.policy_var.get(), "ask")
        self.engine.set_policy(pol)
        self.enqueue_log(self._t("log_pol_changed", pol=pol))

    def _on_top_autoreview_selected(self, _ev=None) -> None:
        mode = self._label_to_ar.get(self.ar_top_var.get(), "off")
        self.ar_mode_var.set(self._ar_labels[mode])
        self.reviewer.update_settings(mode=mode)
        self.engine.save_to_config()
        self.enqueue_log(self._t("log_ar_changed", mode=mode))

    def _toggle_pause(self) -> None:
        paused = self.daemon.toggle_pause()
        self.pause_btn.configure(text=self._t("btn_resume") if paused else self._t("btn_pause"))
        self.mark_dirty()

    def _selected_workspace(self) -> Optional[Path]:
        sel = self.sess_tree.selection()
        if not sel:
            return None
        return Path(sel[0])

    def get_session_label(self, account: str, sess_id: str, ws: Optional[Path] = None) -> str:
        labels = self.daemon.cfg.get("session_labels") if isinstance(self.daemon.cfg, dict) else None
        if isinstance(labels, dict):
            if account:
                val = labels.get(f"{account}/{sess_id}")
                if val:
                    return str(val).strip()
            val2 = labels.get(sess_id)
            if val2:
                return str(val2).strip()
        if ws is not None:
            return workspace_resolver.read_session_title(ws)
        return ""

    def set_session_label(self, account: str, sess_id: str, session_name: str, persist: bool = True) -> None:
        s_clean = (session_name or "").strip()
        if isinstance(self.daemon.cfg, dict):
            s_map = self.daemon.cfg.setdefault("session_labels", {})
            s_key = f"{account}/{sess_id}" if account else sess_id
            if s_clean:
                s_map[s_key] = s_clean
            else:
                s_map.pop(s_key, None)
                s_map.pop(sess_id, None)
        if persist and self.daemon.config_path:
            cfg_path: Path = self.daemon.config_path
            try:
                existing: Dict[str, Any] = {}
                if cfg_path.is_file():
                    existing = json.loads(cfg_path.read_text(encoding="utf-8", errors="replace"))
                if isinstance(self.daemon.cfg, dict):
                    existing["session_labels"] = dict(self.daemon.cfg.get("session_labels") or {})
                tmp = cfg_path.with_name(cfg_path.name + ".tmp")
                tmp.write_text(json.dumps(existing, ensure_ascii=False, indent=2), encoding="utf-8")
                tmp.replace(cfg_path)
            except Exception:
                pass
        self.enqueue_log(
            self._t(
                "log_names_updated",
                account=account or "-",
                sid=sess_id,
                sname=s_clean or "-",
            )
        )
        self.mark_dirty()

    def _edit_selected_session_labels(self) -> None:
        ws = self._selected_workspace()
        if not ws:
            messagebox.showinfo(self._t("dlg_info"), self._t("dlg_pick_session"))
            return
        sess_id, account = workspace_resolver.extract_session_info(ws)
        dlg = tk.Toplevel(self.root)
        dlg.title(self._t("dlg_edit_names_title"))
        dlg.transient(self.root)
        dlg.grab_set()
        dlg.resizable(False, False)

        frm = ttk.Frame(dlg, padding=14)
        frm.pack(fill="both", expand=True)

        s_var = tk.StringVar(value=self.get_session_label(account, sess_id, ws=ws))

        ttk.Label(frm, text=self._t("dlg_edit_names_session", account=account or "-", sid=sess_id)).grid(
            row=0, column=0, sticky="w", pady=(0, 8), padx=(0, 8)
        )
        s_ent = ttk.Entry(frm, textvariable=s_var, width=36)
        s_ent.grid(row=0, column=1, sticky="ew", pady=(0, 8))

        hint_lbl = ttk.Label(frm, text=self._t("dlg_edit_names_hint"), wraplength=self._px(420), foreground="#64748b")
        hint_lbl.grid(row=1, column=0, columnspan=2, sticky="w", pady=(0, 10))

        def _do_save(_ev=None) -> None:
            self.set_session_label(account, sess_id, s_var.get(), persist=True)
            dlg.destroy()

        btns = ttk.Frame(frm)
        btns.grid(row=2, column=0, columnspan=2, sticky="e")
        ttk.Button(btns, text=self._t("dlg_cancel"), command=dlg.destroy).pack(side="right")
        ttk.Button(btns, text=self._t("dlg_save"), command=_do_save).pack(side="right", padx=(0, 8))

        dlg.bind("<Return>", _do_save)
        dlg.bind("<Escape>", lambda _ev: dlg.destroy())
        s_ent.focus_set()
        dlg.update_idletasks()
        px = self.root.winfo_rootx() + max(20, (self.root.winfo_width() - dlg.winfo_reqwidth()) // 2)
        py = self.root.winfo_rooty() + max(20, (self.root.winfo_height() - dlg.winfo_reqheight()) // 2)
        dlg.geometry(f"+{px}+{py}")

    def _on_session_selected(self, _ev=None) -> None:
        ws = self._selected_workspace()
        if not ws:
            return
        sess_id, account = workspace_resolver.extract_session_info(ws)
        s_name = self.get_session_label(account, sess_id, ws=ws)
        acct_disp = account or "-"
        sid_disp = f"{sess_id} ({s_name})" if s_name else sess_id
        disp_ws = self.engine.ws_resolver.format_display_workspace(ws)
        if disp_ws:
            self.sel_ws_var.set(self._t("ws_preview_bound", acct=acct_disp, sid=sid_disp, ws=disp_ws))
        else:
            self.sel_ws_var.set(self._t("ws_preview_unbound", acct=acct_disp, sid=sid_disp))

    def _interrupt_selected_session(self) -> None:
        ws = self._selected_workspace()
        if not ws:
            messagebox.showinfo(self._t("dlg_info"), self._t("dlg_pick_session"))
            return
        sess_id, _ = workspace_resolver.extract_session_info(ws)
        ok = self.daemon.shell_mgr.interrupt_workspace(ws)
        self.enqueue_log(self._t("log_int_sent" if ok else "log_int_idle", sid=sess_id))

    def _restart_selected_session(self) -> None:
        ws = self._selected_workspace()
        if not ws:
            messagebox.showinfo(self._t("dlg_info"), self._t("dlg_pick_session"))
            return
        sess_id, _ = workspace_resolver.extract_session_info(ws)
        self.daemon.shell_mgr.restart_workspace(ws)
        self.enqueue_log(self._t("log_term_reset", sid=sess_id))
        self.mark_dirty()

    def _open_selected_workspace(self) -> None:
        ws = self._selected_workspace()
        if not ws:
            messagebox.showinfo(self._t("dlg_info"), self._t("dlg_pick_session"))
            return
        sess_id, _ = workspace_resolver.extract_session_info(ws)
        folders = self.engine.ws_resolver.get_configured_folders(ws)
        if not folders:
            messagebox.showinfo(self._t("dlg_no_ws_title"), self._t("dlg_no_ws_body", sid=sess_id))
            return
        if hasattr(os, "startfile"):
            for folder in folders:
                if Path(folder).is_dir():
                    os.startfile(folder)
                    break

    def _reseed_all(self) -> None:
        count = self.daemon.seed_all(force=True)
        self.enqueue_log(self._t("log_reseeded", n=count))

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
                hr_str = self._t("yes") if t.high_risk else self._t("no")
                lines = [
                    self._t("pend_det_hdr", tid=t.ticket_id, sid=t.session_id, src=t.source, hr=hr_str),
                    self._t("pend_det_ws", ws=t.display_workspace or self._t("ws_none")),
                ]
                if t.display_workspace:
                    lines.append(self._t("pend_det_cwd", cwd=t.cwd))
                if t.risk_reasons:
                    sep = "; " if self.lang == "en" else "；"
                    loc_r = [i18n.localize_engine_text(r, self.lang) for r in t.risk_reasons]
                    lines.append(self._t("pend_det_risk", reasons=sep.join(loc_r)))
                if t.escalation_note:
                    lines.append(t.escalation_note)
                prop_r = i18n.localize_engine_text(str(t.proposal.get("reason", "")), self.lang)
                lines.append(self._t("pend_det_prop", prop=prop_r))
                lines.append(f"\n{self._t('pend_det_cmd')}\n{t.redacted_command}")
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
                messagebox.showwarning(self._t("dlg_cannot_del"), msg)

    def _add_redline(self) -> None:
        ok, msg = self.engine.add_custom_redline(
            self.rl_kind_var.get(),
            self.rl_pat_var.get(),
            name=self.rl_name_var.get(),
        )
        if not ok:
            messagebox.showwarning(self._t("dlg_add_fail"), msg)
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
        segs_str = " | ".join(f"[{s.norm_head}] {s.raw}" for s in an.segments) or self._t("sb_empty")
        icon = (
            self._t("sb_pass")
            if v.approved
            else (self._t("sb_redline") if v.stage == "redline" else self._t("sb_review"))
        )
        self.sandbox_res_var.set(
            self._t(
                "sb_result_fmt",
                icon=icon,
                stage=v.stage,
                risk=v.risk_level,
                reason=v.reason,
                cnt=len(an.segments),
                segs=segs_str,
            )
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
            messagebox.showwarning(self._t("dlg_wl_fail"), msg)
            return
        self.wl_pat_var.set("")
        self.wl_note_var.set("")
        self.enqueue_log(f"[ui] {msg}")

    def _import_readonly_presets(self) -> None:
        added = 0
        for kind, pat, note_key in SAFE_READONLY_PRESET_KEYS:
            ok, _ = self.engine.add_whitelist_rule(kind, pat, note=self._t(note_key))
            if ok:
                added += 1
        self.enqueue_log(self._t("log_presets_added", n=added))

    def _on_provider_changed(self, _ev=None) -> None:
        prov = self.ar_prov_var.get()
        cur_url = self.ar_url_var.get().strip()
        if not cur_url or cur_url in PROVIDER_DEFAULTS.values():
            self.ar_url_var.set(PROVIDER_DEFAULTS.get(prov, ""))

    def _apply_ar_form_to_reviewer(self) -> None:
        mode = self._label_to_ar.get(self.ar_mode_var.get(), "off")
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
        self.ar_top_var.set(self._ar_labels[mode])
        self.engine.save_to_config()

    def _save_autoreview_settings(self) -> None:
        self._apply_ar_form_to_reviewer()
        self.ar_status_var.set(self._t("ar_saved"))
        self.enqueue_log(self._t("log_ar_saved", mode=self.reviewer.mode, model=self.reviewer.model))

    def _post_ui(self, fn: Callable[[], None]) -> None:
        """Thread-safe dispatch to the Tk main thread (avoids cross-thread root.after hangs)."""
        self._ui_queue.put(fn)

    def _fetch_models_async(self) -> None:
        self._apply_ar_form_to_reviewer()
        self.ar_status_var.set(self._t("ar_fetching"))

        def _worker() -> None:
            try:
                models = self.reviewer.fetch_models()
                self.enqueue_log(f"[auto_review] fetched {len(models)} model(s)")
                self._post_ui(lambda m=models: self._on_models_fetched(True, m, ""))
            except Exception as exc:
                err_msg = str(exc)
                self.enqueue_log(f"[auto_review] fetch_models failed: {err_msg}")
                self._post_ui(lambda e=err_msg: self._on_models_fetched(False, [], e))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_models_fetched(self, ok: bool, models: List[str], err: str) -> None:
        if not ok:
            self.ar_status_var.set(self._t("ar_fetch_fail", err=err[:80]))
            return
        self.ar_model_cb["values"] = models
        if models and not self.ar_model_var.get().strip():
            self.ar_model_var.set(models[0])
        self.ar_status_var.set(self._t("ar_fetch_ok", n=len(models)))

    def _test_autoreview_async(self) -> None:
        self._apply_ar_form_to_reviewer()
        self.ar_status_var.set(self._t("ar_testing"))

        def _worker() -> None:
            ok, msg = self.reviewer.test_connection()
            self.enqueue_log(f"[auto_review] test_connection: {msg}")
            self._post_ui(lambda o=ok, m=msg: self.ar_status_var.set(("✓ " if o else "✕ ") + m[:95]))

        threading.Thread(target=_worker, daemon=True).start()

    # ---- Tab 6: Graphical MCP Configuration & Tool Inspector ----

    def _build_tab_mcp(self) -> None:
        top_bar = ttk.Frame(self.tab_mcp)
        top_bar.pack(fill="x", pady=(0, 6))
        self._mcp_top_bar = top_bar
        ttk.Button(top_bar, text=self._t("btn_mcp_del"), command=self._mcp_delete_selected).pack(side="right")
        ttk.Button(top_bar, text=self._t("btn_mcp_new"), command=self._mcp_new_form).pack(side="left", padx=(0, 6))
        ttk.Button(top_bar, text=self._t("btn_mcp_toggle"), command=self._mcp_toggle_selected).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(top_bar, text=self._t("btn_mcp_probe"), command=self._mcp_probe_selected_async).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(top_bar, text=self._t("btn_mcp_probe_all"), command=self._mcp_probe_all_async).pack(
            side="left", padx=(0, 12)
        )
        ttk.Button(top_bar, text=self._t("btn_mcp_json"), command=self._mcp_open_json_import_modal).pack(
            side="left", padx=(0, 6)
        )

        mcp_search_bar = ttk.Frame(self.tab_mcp)
        mcp_search_bar.pack(fill="x", pady=(0, 6))
        ttk.Label(mcp_search_bar, text=self._t("lbl_mcp_search")).pack(side="left", padx=(0, 6))
        self.mcp_tool_search_var = tk.StringVar()
        self.mcp_tool_search_entry = ttk.Entry(mcp_search_bar, textvariable=self.mcp_tool_search_var, width=36)
        self.mcp_tool_search_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        ttk.Button(
            mcp_search_bar,
            text=self._t("btn_clear_search"),
            width=7,
            command=lambda: self.mcp_tool_search_var.set(""),
        ).pack(side="left")
        self.mcp_tool_search_var.trace_add("write", lambda *_: self._on_mcp_search_changed())

        cols = ("status", "id", "transport", "approval", "conn_mode", "probe")
        self.mcp_tree = self._create_scrolled_treeview(self.tab_mcp, cols, height=5, expand=False, pady=(0, 8))
        self.mcp_tree.heading("status", text=self._t("col_status"))
        self.mcp_tree.heading("id", text=self._t("col_mcp_id"))
        self.mcp_tree.heading("transport", text=self._t("col_mcp_proto"))
        self.mcp_tree.heading("approval", text=self._t("col_mcp_appr"))
        self.mcp_tree.heading("conn_mode", text=self._t("col_mcp_conn"))
        self.mcp_tree.heading("probe", text=self._t("col_mcp_probe"))
        self.mcp_tree.column("status", width=self._px(88), minwidth=self._px(78), stretch=False, anchor="center")
        self.mcp_tree.column("id", width=self._px(165), minwidth=self._px(130), stretch=False)
        self.mcp_tree.column("transport", width=self._px(82), minwidth=self._px(72), stretch=False, anchor="center")
        self.mcp_tree.column("approval", width=self._px(135), minwidth=self._px(115), stretch=False, anchor="center")
        self.mcp_tree.column("conn_mode", width=self._px(135), minwidth=self._px(115), stretch=False, anchor="center")
        self.mcp_tree.column("probe", width=self._px(410), minwidth=self._px(240), stretch=True)
        self.mcp_tree.bind("<<TreeviewSelect>>", self._on_mcp_tree_select)

        split = ttk.PanedWindow(self.tab_mcp, orient="horizontal")
        split.pack(fill="both", expand=True)

        form_box = ttk.LabelFrame(split, text=self._t("lf_mcp_form"))
        insp_box = ttk.LabelFrame(split, text=self._t("lf_mcp_insp"))
        split.add(form_box, weight=3)
        split.add(insp_box, weight=2)

        f1 = ttk.Frame(form_box)
        f1.pack(fill="x", pady=(0, 5))
        ttk.Label(f1, text=self._t("lbl_mcp_id")).pack(side="left")
        self.mcp_id_var = tk.StringVar()
        ttk.Entry(f1, textvariable=self.mcp_id_var, width=18).pack(side="left", padx=(4, 10))

        self.mcp_enabled_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(f1, text=self._t("chk_enabled"), variable=self.mcp_enabled_var).pack(side="left", padx=(0, 10))

        ttk.Label(f1, text=self._t("lbl_proto")).pack(side="left")
        self.mcp_trans_var = tk.StringVar(value="stdio")
        trans_cb = ttk.Combobox(
            f1, textvariable=self.mcp_trans_var, values=["stdio", "http"], state="readonly", width=8
        )
        trans_cb.pack(side="left", padx=(4, 10))
        trans_cb.bind("<<ComboboxSelected>>", lambda _e: self._sync_mcp_transport_frames())

        ttk.Label(f1, text=self._t("lbl_timeout_ms")).pack(side="left")
        self.mcp_timeout_var = tk.StringVar(value="30000")
        ttk.Entry(f1, textvariable=self.mcp_timeout_var, width=8).pack(side="left", padx=(4, 0))

        f2 = ttk.Frame(form_box)
        f2.pack(fill="x", pady=(0, 5))
        ttk.Label(f2, text=self._t("lbl_sec_appr")).pack(side="left")
        self.mcp_appr_var = tk.StringVar(value=self._t("mcp_appr_ask"))
        ttk.Combobox(
            f2,
            textvariable=self.mcp_appr_var,
            values=[self._t("mcp_appr_ask"), self._t("mcp_appr_trusted")],
            state="readonly",
            width=25,
        ).pack(side="left", padx=(4, 12))

        self.mcp_keepalive_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(f2, text=self._t("chk_keepalive"), variable=self.mcp_keepalive_var).pack(side="left")

        f3 = ttk.Frame(form_box)
        f3.pack(fill="x", pady=(0, 6))
        ttk.Label(f3, text=self._t("lbl_desc")).pack(side="left")
        self.mcp_desc_var = tk.StringVar()
        ttk.Entry(f3, textvariable=self.mcp_desc_var).pack(side="left", fill="x", expand=True, padx=(4, 0))

        self.mcp_dyn_holder = ttk.Frame(form_box)
        self.mcp_dyn_holder.pack(fill="both", expand=True)

        # Stdio subframe
        self.mcp_stdio_frame = ttk.Frame(self.mcp_dyn_holder)
        sc1 = ttk.Frame(self.mcp_stdio_frame)
        sc1.pack(fill="x", pady=(0, 4))
        ttk.Button(sc1, text=self._t("btn_browse"), width=8, command=self._mcp_browse_cmd).pack(side="right")
        ttk.Label(sc1, text="Command:", width=11).pack(side="left")
        self.mcp_cmd_var = tk.StringVar()
        ttk.Entry(sc1, textvariable=self.mcp_cmd_var, font=("Consolas", 9)).pack(
            side="left", fill="x", expand=True, padx=(4, 6)
        )

        sc2 = ttk.Frame(self.mcp_stdio_frame)
        sc2.pack(fill="x", pady=(0, 4))
        ttk.Button(sc2, text=self._t("btn_dir"), width=8, command=self._mcp_browse_cwd).pack(side="right")
        ttk.Label(sc2, text=self._t("lbl_cwd"), width=11).pack(side="left")
        self.mcp_cwd_var = tk.StringVar()
        ttk.Entry(sc2, textvariable=self.mcp_cwd_var, font=("Consolas", 9)).pack(
            side="left", fill="x", expand=True, padx=(4, 6)
        )

        ttk.Label(self.mcp_stdio_frame, text=self._t("lbl_mcp_args")).pack(anchor="w")
        self.mcp_args_txt = tk.Text(self.mcp_stdio_frame, height=3, font=("Consolas", 9), wrap="none")
        self.mcp_args_txt.pack(fill="x", pady=(2, 4))

        ttk.Label(self.mcp_stdio_frame, text=self._t("lbl_mcp_env")).pack(anchor="w")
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
            text=self._t("chk_show"),
            variable=self.mcp_show_tok_var,
            command=lambda: self.mcp_token_entry.configure(show="" if self.mcp_show_tok_var.get() else "*"),
        ).pack(side="right")
        ttk.Label(hc2, text="Bearer Token:", width=12).pack(side="left")
        self.mcp_token_var = tk.StringVar()
        self.mcp_token_entry = ttk.Entry(hc2, textvariable=self.mcp_token_var, show="*", font=("Consolas", 9))
        self.mcp_token_entry.pack(side="left", fill="x", expand=True, padx=(4, 6))

        ttk.Label(self.mcp_http_frame, text=self._t("lbl_mcp_headers")).pack(anchor="w")
        self.mcp_headers_txt = tk.Text(self.mcp_http_frame, height=5, font=("Consolas", 9), wrap="none")
        self.mcp_headers_txt.pack(fill="both", expand=True, pady=(2, 4))

        save_row = ttk.Frame(form_box)
        save_row.pack(fill="x", pady=(6, 0))
        ttk.Button(save_row, text=self._t("btn_mcp_save"), command=self._mcp_save_form).pack(side="right")
        self.mcp_status_var = tk.StringVar(value=self._t("mcp_status_init"))
        ttk.Label(save_row, textvariable=self.mcp_status_var, foreground="#2563eb").pack(
            side="left", fill="x", expand=True
        )

        # Right Tool Inspector
        it1 = ttk.Frame(insp_box)
        it1.pack(fill="x", pady=(0, 4))
        ttk.Button(it1, text=self._t("btn_try_run"), command=self._mcp_run_tool_sandbox_async).pack(side="right")
        ttk.Label(it1, text=self._t("lbl_avail_tools")).pack(side="left")
        self.mcp_tool_var = tk.StringVar()
        self.mcp_tool_cb = ttk.Combobox(it1, textvariable=self.mcp_tool_var, state="readonly")
        self.mcp_tool_cb.pack(side="left", fill="x", expand=True, padx=(6, 6))
        self.mcp_tool_cb.bind("<<ComboboxSelected>>", self._on_mcp_tool_selected)

        self.mcp_tool_desc_var = tk.StringVar(value=self._t("mcp_insp_init"))
        mcp_desc_lbl = ttk.Label(insp_box, textvariable=self.mcp_tool_desc_var, foreground="#475569")
        mcp_desc_lbl.pack(fill="x", anchor="w", pady=(0, 4))
        bind_auto_wrap(mcp_desc_lbl, pad=16, min_wrap=180)

        ttk.Label(insp_box, text=self._t("lbl_call_args")).pack(anchor="w")
        self.mcp_call_args_txt = tk.Text(insp_box, height=5, font=("Consolas", 9), wrap="word")
        self.mcp_call_args_txt.insert("1.0", "{\n}")
        self.mcp_call_args_txt.pack(fill="x", pady=(2, 6))

        ttk.Label(insp_box, text=self._t("lbl_call_out")).pack(anchor="w")
        out_holder = tk.Frame(insp_box, bg="#0f172a")
        out_holder.pack(fill="both", expand=True, pady=(2, 0))
        self.mcp_call_out_txt = tk.Text(
            out_holder,
            height=6,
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
        path = filedialog.askopenfilename(title=self._t("dlg_browse_cmd"))
        if path:
            self.mcp_cmd_var.set(path)

    def _mcp_browse_cwd(self) -> None:
        path = filedialog.askdirectory(title=self._t("dlg_browse_cwd"))
        if path:
            self.mcp_cwd_var.set(path)

    def _mcp_new_form(self) -> None:
        self.mcp_tree.selection_remove(*self.mcp_tree.selection())
        self.mcp_id_var.set("")
        self.mcp_enabled_var.set(True)
        self.mcp_trans_var.set("stdio")
        self.mcp_timeout_var.set("30000")
        self.mcp_appr_var.set(self._t("mcp_appr_ask"))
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
        self.mcp_status_var.set(self._t("mcp_status_cleared"))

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
            self._t("mcp_appr_trusted") if full.get("approval") == "trusted" else self._t("mcp_appr_ask")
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

    def _on_mcp_search_changed(self) -> None:
        self.mark_dirty()
        sel = self.mcp_tree.selection()
        if sel:
            self._populate_inspector_for_server(sel[0])

    def _populate_inspector_for_server(self, server_id: str) -> None:
        snaps = {s["config"]["id"]: s for s in self.mcp_mgr.snapshot()}
        item = snaps.get(server_id)
        tools = (item["runtime"].get("tools") if item else None) or []
        self._current_mcp_tools = list(tools)
        q = self.mcp_tool_search_var.get().strip().lower() if hasattr(self, "mcp_tool_search_var") else ""
        if q:
            filtered = [
                t for t in tools
                if q in str(t.get("name") or "").lower() or q in str(t.get("description") or "").lower()
            ]
        else:
            filtered = list(tools)
        names = [t["name"] for t in filtered]
        self.mcp_tool_cb["values"] = names
        if names:
            if self.mcp_tool_var.get() not in names:
                self.mcp_tool_var.set(names[0])
            self._on_mcp_tool_selected()
        else:
            self.mcp_tool_var.set("")
            if tools and q:
                self.mcp_tool_desc_var.set(self._t("mcp_search_no_match", q=q))
            else:
                self.mcp_tool_desc_var.set(self._t("mcp_insp_unprobed", sid=server_id))

    def _on_mcp_tool_selected(self, _ev=None) -> None:
        tname = self.mcp_tool_var.get()
        for t in self._current_mcp_tools:
            if t["name"] == tname:
                schema = t.get("inputSchema") or {}
                props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
                req_fields = schema.get("required") if isinstance(schema.get("required"), list) else []
                desc = t.get("description") or self._t("mcp_no_desc")
                if req_fields:
                    desc += f" | {self._t('mcp_req_fields')}: {', '.join(str(x) for x in req_fields)}"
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
            messagebox.showerror(self._t("dlg_save_mcp_fail"), str(exc))
            return

        self.mcp_status_var.set(self._t("mcp_status_saved", sid=norm["id"]))
        self.enqueue_log(self._t("log_mcp_saved", sid=norm["id"], trans=trans, appr=appr))
        self.refresh_all_views()
        if norm["id"] in self.mcp_tree.get_children():
            self.mcp_tree.selection_set(norm["id"])
        if norm.get("enabled", True):
            self._probe_server_bg(norm["id"])

    def _probe_server_bg(self, server_id: str) -> None:
        def _worker() -> None:
            res = self.mcp_mgr.probe_server(server_id)
            if res["ok"]:
                msg = self._t("mcp_probe_ok", sid=server_id, ms=res["latency_ms"], n=len(res["tools"]))
            else:
                msg = self._t("mcp_probe_fail", sid=server_id, err=res["error"][:90])
            self.enqueue_log(f"[mcp] {msg}")
            self._post_ui(lambda sid=server_id, m=msg: self._after_probe_ui(sid, m))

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
            self.enqueue_log(self._t("log_mcp_toggled", sid=sid))

    def _mcp_delete_selected(self) -> None:
        sel = self.mcp_tree.selection()
        if not sel:
            return
        sid = sel[0]
        if not messagebox.askyesno(self._t("dlg_confirm_del"), self._t("dlg_confirm_del_mcp", sid=sid)):
            return
        self.mcp_mgr.remove_server(sid)
        self.enqueue_log(self._t("log_mcp_deleted", sid=sid))
        self._mcp_new_form()

    def _mcp_probe_selected_async(self) -> None:
        sel = self.mcp_tree.selection()
        sid = sel[0] if sel else self.mcp_id_var.get().strip()
        if not sid:
            messagebox.showinfo(self._t("dlg_info"), self._t("dlg_pick_mcp"))
            return
        self.mcp_status_var.set(self._t("mcp_probing_one", sid=sid))
        self._probe_server_bg(sid)

    def _mcp_probe_all_async(self) -> None:
        enabled_ids = [s["config"]["id"] for s in self.mcp_mgr.snapshot() if s["config"].get("enabled", True)]
        if not enabled_ids:
            self.mcp_status_var.set(self._t("mcp_no_enabled"))
            return
        self.mcp_status_var.set(self._t("mcp_probing_all", n=len(enabled_ids)))
        for sid in enabled_ids:
            self._probe_server_bg(sid)

    def _mcp_open_json_import_modal(self) -> None:
        dlg = tk.Toplevel(self.root)
        dlg.title(self._t("win_title_import_json", app=APP_DISPLAY_NAME))
        w, h = self._px(620), self._px(420)
        dlg.minsize(self._px(540), self._px(360))
        dlg.geometry(f"{w}x{h}")
        dlg.transient(self.root)
        dlg.grab_set()

        box = ttk.Frame(dlg, padding=self._px(12))
        box.pack(fill="both", expand=True)
        lbl = ttk.Label(box, text=self._t("json_modal_hint"))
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
                messagebox.showerror(self._t("dlg_import_fail"), str(exc), parent=dlg)
                return
            ids_str = ", ".join(ids)
            self.enqueue_log(self._t("log_mcp_imported", cnt=cnt, ids=ids_str))
            self.mcp_status_var.set(self._t("mcp_import_ok", cnt=cnt, ids=ids_str))
            dlg.destroy()
            self.refresh_all_views()
            for sid in ids:
                self._probe_server_bg(sid)

        b_row = ttk.Frame(box)
        b_row.pack(fill="x")
        ttk.Button(b_row, text=self._t("btn_cancel"), command=dlg.destroy).pack(side="right")
        ttk.Button(b_row, text=self._t("btn_parse_import"), command=_do_import).pack(side="right", padx=(0, 8))

    def _mcp_run_tool_sandbox_async(self) -> None:
        sel = self.mcp_tree.selection()
        sid = sel[0] if sel else self.mcp_id_var.get().strip()
        tname = self.mcp_tool_var.get().strip()
        if not sid or not tname:
            messagebox.showinfo(self._t("dlg_info"), self._t("dlg_pick_mcp_tool"))
            return
        raw_args = self.mcp_call_args_txt.get("1.0", "end").strip() or "{}"
        try:
            args_obj = json.loads(raw_args)
            if not isinstance(args_obj, dict):
                raise ValueError(self._t("dlg_json_must_obj"))
        except Exception as exc:
            messagebox.showerror(self._t("dlg_json_err"), str(exc))
            return

        self.mcp_call_out_txt.delete("1.0", "end")
        self.mcp_call_out_txt.insert("1.0", self._t("mcp_calling", sid=sid, tool=tname))

        def _worker() -> None:
            started = time.perf_counter()
            ok = False
            res_obj = None
            err_msg = None
            try:
                res_obj = self.mcp_mgr.call_tool(sid, tname, args_obj)
                ok = True
                ms = int((time.perf_counter() - started) * 1000)
                pretty = self._t("mcp_call_ok", ms=ms) + json.dumps(res_obj, ensure_ascii=False, indent=2)
            except Exception as exc:
                ms = int((time.perf_counter() - started) * 1000)
                err_msg = str(exc)
                pretty = self._t("mcp_call_fail", ms=ms, err=err_msg)
            al = getattr(self.daemon, "audit_logger", None)
            if al is not None:
                try:
                    al.log_mcp(
                        session_id="gui",
                        workspace="",
                        request_id=f"gui-{int(time.time() * 1000)}",
                        tool="mcp_call",
                        server=sid,
                        mcp_tool=tname,
                        arguments=args_obj,
                        ok=ok,
                        stage="trusted" if ok else "error",
                        elapsed_ms=ms,
                        error=err_msg,
                        result=res_obj,
                        source="gui_inspector",
                    )
                except Exception:
                    pass
            self._post_ui(
                lambda p=pretty: (self.mcp_call_out_txt.delete("1.0", "end"), self.mcp_call_out_txt.insert("1.0", p))
            )

        threading.Thread(target=_worker, daemon=True).start()

    # ---- Tab 7: Audit Logs (Commands & MCP) ----
    def _build_tab_audit(self) -> None:
        info_bar = ttk.Frame(self.tab_audit)
        info_bar.pack(fill="x", pady=(0, self._px(6)))
        self.audit_info_var = tk.StringVar(value="")
        info_lbl = ttk.Label(info_bar, textvariable=self.audit_info_var, foreground="#334155")
        info_lbl.pack(side="left", fill="x", expand=True)
        bind_auto_wrap(info_lbl, pad=20, min_wrap=280)
        ttk.Button(info_bar, text=self._t("audit_btn_prune"), command=self._audit_prune_now).pack(side="right", padx=(6, 0))
        ttk.Button(info_bar, text=self._t("audit_btn_open_data"), command=self._audit_open_data_dir).pack(side="right", padx=(6, 0))
        ttk.Button(info_bar, text=self._t("audit_btn_open_logs"), command=self._audit_open_logs_dir).pack(side="right", padx=(6, 0))

        flt_bar = ttk.Frame(self.tab_audit)
        flt_bar.pack(fill="x", pady=(0, self._px(6)))
        ttk.Label(flt_bar, text=self._t("audit_cat_lbl")).pack(side="left")
        self.audit_cat_var = tk.StringVar(value="commands")
        ttk.Radiobutton(
            flt_bar,
            text=self._t("audit_cat_commands"),
            variable=self.audit_cat_var,
            value="commands",
            command=self._on_audit_category_changed,
        ).pack(side="left", padx=(6, 8))
        ttk.Radiobutton(
            flt_bar,
            text=self._t("audit_cat_mcp"),
            variable=self.audit_cat_var,
            value="mcp",
            command=self._on_audit_category_changed,
        ).pack(side="left", padx=(0, 14))

        ttk.Label(flt_bar, text=self._t("audit_date_lbl")).pack(side="left")
        self.audit_date_var = tk.StringVar(value="")
        self.audit_date_cb = ttk.Combobox(flt_bar, textvariable=self.audit_date_var, state="readonly", width=14)
        self.audit_date_cb.pack(side="left", padx=(6, 14))
        self.audit_date_cb.bind("<<ComboboxSelected>>", lambda _e: self.refresh_audit_view(force=True))

        ttk.Label(flt_bar, text=self._t("audit_search_lbl")).pack(side="left")
        self.audit_kw_var = tk.StringVar(value="")
        kw_ent = ttk.Entry(flt_bar, textvariable=self.audit_kw_var, width=24)
        kw_ent.pack(side="left", padx=(6, 6))
        kw_ent.bind("<Return>", lambda _e: self.refresh_audit_view(force=True))
        ttk.Button(flt_bar, text=self._t("audit_btn_refresh"), command=lambda: self.refresh_audit_view(force=True)).pack(side="left")

        cols = ("time", "session", "channel", "result", "stage", "summary")
        self.audit_tree = self._create_scrolled_treeview(self.tab_audit, cols, height=11, expand=True, pady=(0, self._px(6)))
        self.audit_tree.heading("time", text=self._t("audit_col_time"))
        self.audit_tree.heading("session", text=self._t("audit_col_session"))
        self.audit_tree.heading("channel", text=self._t("audit_col_channel"))
        self.audit_tree.heading("result", text=self._t("audit_col_result"))
        self.audit_tree.heading("stage", text=self._t("audit_col_stage"))
        self.audit_tree.heading("summary", text=self._t("audit_col_summary"))
        self.audit_tree.column("time", width=self._px(84), minwidth=self._px(72), stretch=False)
        self.audit_tree.column("session", width=self._px(140), minwidth=self._px(100), stretch=False)
        self.audit_tree.column("channel", width=self._px(120), minwidth=self._px(85), stretch=False)
        self.audit_tree.column("result", width=self._px(88), minwidth=self._px(72), stretch=False)
        self.audit_tree.column("stage", width=self._px(130), minwidth=self._px(95), stretch=False)
        self.audit_tree.column("summary", width=self._px(380), minwidth=self._px(200), stretch=True)
        self.audit_tree.bind("<<TreeviewSelect>>", self._on_audit_row_select)

        det_box = ttk.LabelFrame(self.tab_audit, text=self._t("audit_det_lf"))
        det_box.pack(fill="x")
        det_holder = tk.Frame(det_box, bg="#0f172a")
        det_holder.pack(fill="x")
        self.audit_det_txt = tk.Text(
            det_holder,
            height=7,
            bg="#0f172a",
            fg="#e2e8f0",
            font=("Consolas", 9),
            wrap="word",
            relief="flat",
            padx=8,
            pady=6,
        )
        det_scroll = ttk.Scrollbar(det_holder, orient="vertical", command=self.audit_det_txt.yview)
        self.audit_det_txt.configure(yscrollcommand=det_scroll.set)
        det_scroll.pack(side="right", fill="y")
        self.audit_det_txt.pack(side="left", fill="both", expand=True)
        self.audit_det_txt.insert("1.0", self._t("audit_det_empty"))
        self.audit_det_txt.configure(state="disabled")

    def _on_audit_category_changed(self) -> None:
        self.audit_date_var.set("")
        self.refresh_audit_view(force=True)

    def _audit_open_logs_dir(self) -> None:
        al = getattr(self.daemon, "audit_logger", None)
        if al is None:
            return
        try:
            al.logs_dir.mkdir(parents=True, exist_ok=True)
            os.startfile(str(al.logs_dir))  # type: ignore[attr-defined]
        except Exception:
            pass

    def _audit_open_data_dir(self) -> None:
        al = getattr(self.daemon, "audit_logger", None)
        target = al.data_dir if al is not None else self.daemon.data_dir
        try:
            Path(target).mkdir(parents=True, exist_ok=True)
            os.startfile(str(target))  # type: ignore[attr-defined]
        except Exception:
            pass

    def _audit_prune_now(self) -> None:
        al = getattr(self.daemon, "audit_logger", None)
        if al is None:
            return
        removed = al.cleanup_expired_logs()
        self.refresh_audit_view(force=True)
        messagebox.showinfo(self._t("dlg_info"), self._t("audit_pruned_msg", n=removed, days=al.retention_days))

    def _on_audit_row_select(self, _ev=None) -> None:
        sel = self.audit_tree.selection()
        if not sel:
            return
        try:
            idx = int(sel[0])
            rec = self._audit_entries[idx]
        except (ValueError, IndexError):
            return
        pretty = json.dumps(rec, ensure_ascii=False, indent=2)
        self.audit_det_txt.configure(state="normal")
        self.audit_det_txt.delete("1.0", "end")
        self.audit_det_txt.insert("1.0", pretty)
        self.audit_det_txt.configure(state="disabled")

    def refresh_audit_view(self, force: bool = False) -> None:
        al = getattr(self.daemon, "audit_logger", None)
        if al is None or not hasattr(self, "audit_tree"):
            return
        if not force and not self._audit_dirty:
            return
        self._audit_dirty = False
        stats = al.get_stats()
        self.audit_info_var.set(
            self._t(
                "audit_info_fmt",
                dir=stats["data_dir"],
                days=stats["retention_days"],
                cmd_days=stats["command_days"],
                mcp_days=stats["mcp_days"],
            )
        )
        cat = self.audit_cat_var.get() or "commands"
        dates = al.list_dates(cat)
        self.audit_date_cb["values"] = dates
        cur_date = self.audit_date_var.get().strip()
        if dates:
            if cur_date not in dates:
                cur_date = dates[0]
                self.audit_date_var.set(cur_date)
        else:
            cur_date = ""
            self.audit_date_var.set(self._t("audit_no_dates"))

        kw = self.audit_kw_var.get().strip()
        entries = al.read_entries(cat, date_str=cur_date, keyword=kw, limit=500) if cur_date else []
        self._audit_entries = entries
        for item in self.audit_tree.get_children():
            self.audit_tree.delete(item)
        for idx, rec in enumerate(entries):
            row_tag = "odd" if idx % 2 else "even"
            if cat == "commands":
                res_txt = self._t("audit_res_allow") if rec.get("approved") else self._t("audit_res_deny")
                chan = rec.get("source") or "shell"
                stage = f"{rec.get('stage') or '-'} ({rec.get('risk_level') or '-'})"
                summary = (rec.get("command") or "").replace("\n", " ")[:180]
            else:
                res_txt = self._t("audit_res_ok") if rec.get("ok") else self._t("audit_res_err")
                chan = rec.get("server") or rec.get("source") or "bus"
                stage = rec.get("mcp_tool") or rec.get("tool") or "-"
                ms = rec.get("elapsed_ms")
                ms_part = f"[{ms}ms] " if ms is not None else ""
                body = rec.get("error") or rec.get("result_summary") or json.dumps(rec.get("arguments") or {}, ensure_ascii=False)
                summary = (ms_part + str(body)).replace("\n", " ")[:180]
            self.audit_tree.insert(
                "",
                "end",
                iid=str(idx),
                tags=(row_tag,),
                values=(
                    rec.get("time") or "",
                    rec.get("session_id") or "-",
                    chan,
                    res_txt,
                    stage,
                    summary,
                ),
            )

    # ---- Periodic UI Sync ----

    def _periodic_tick(self) -> None:
        if self._closing:
            return
        # Drain thread-safe UI callbacks posted from worker/tray threads
        ui_drained = 0
        while ui_drained < 50:
            try:
                cb = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            ui_drained += 1
            try:
                cb()
            except Exception:
                pass
        # Follow OS language dynamically if configured in auto mode
        if self._follow_system_lang and int(time.time()) % 3 == 0:
            detected = i18n.detect_system_language()
            if detected != self.lang:
                self.set_language(detected)

        drained = 0
        while drained < 80:
            try:
                line = self._log_queue.get_nowait()
            except queue.Empty:
                break
            drained += 1
            self.log_text.configure(state="normal")
            tag = ""
            low = line.lower()
            if "denied" in low or "failed" in low or "红线" in line or "拦截" in line or "失败" in line:
                tag = "denied"
            elif "auto-approved" in low or "auto-review" in low or "代我审核" in line:
                tag = "ai"
            elif "[mcp]" in low:
                tag = "mcp"
            elif "exec " in low or "handled " in low or "connected" in low or "连接成功" in line:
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
            self.status_var.set(self._t("status_paused", ws=len(ws_list)))
            self.status_lbl.configure(bg="#fef3c7", fg="#b45309")
        else:
            self.status_var.set(self._t("status_running", ws=len(ws_list), act=active_cnt))
            self.status_lbl.configure(bg="#ecfdf5", fg="#047857")

        pol_lbl = self._policy_labels.get(self.engine.policy, self._policy_labels["ask"])
        if self.policy_var.get() != pol_lbl:
            self.policy_var.set(pol_lbl)
        ar_lbl = self._ar_labels.get(self.reviewer.mode, self._ar_labels["off"])
        if self.ar_top_var.get() != ar_lbl:
            self.ar_top_var.set(ar_lbl)
        self._refresh_footer_close_badge()
        if self.tray is not None:
            self.tray.update_tooltip()

        # 2. Sessions table (filtered by session name search)
        selected_ws = self._selected_workspace()
        sess_q = self.sess_search_var.get().strip().lower() if hasattr(self, "sess_search_var") else ""
        for item in self.sess_tree.get_children():
            self.sess_tree.delete(item)
        row_idx = 0
        for ws in ws_list:
            ws_s = str(ws)
            sess_id, account = workspace_resolver.extract_session_info(ws)
            session_name = self.get_session_label(account, sess_id, ws=ws)
            disp_ws = self.engine.ws_resolver.format_display_workspace(ws)
            if sess_q:
                haystack = f"{session_name} {sess_id} {account} {disp_ws}".lower()
                if sess_q not in haystack:
                    continue
            info = sess_map.get(ws_s)
            row_tag = "odd" if row_idx % 2 else "even"
            row_idx += 1
            self.sess_tree.insert(
                "",
                "end",
                iid=ws_s,
                tags=(row_tag,),
                values=(
                    account or "-",
                    sess_id,
                    session_name,
                    disp_ws,
                    info["mode"] if info else self._t("mode_idle"),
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
        self.nb.tab(self.tab_pending, text=self._t("tab_pending", n=len(tickets)))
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
                    self._t("risk_high") if t.high_risk else self._t("risk_normal"),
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
            kind_disp = self._t("rl_builtin") if r.get("builtin") else self._t("rl_custom_fmt", kind=r.get("kind"))
            self.rl_tree.insert(
                "",
                "end",
                iid=r["id"],
                tags=("odd" if idx % 2 else "even",),
                values=(
                    self._t("st_enabled") if r.get("enabled", True) else self._t("st_disabled"),
                    kind_disp,
                    i18n.localize_redline_name(r, self.lang),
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
                    self._t("st_enabled") if r.get("enabled", True) else self._t("st_disabled"),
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
            v_disp = {
                "approve": self._t("v_approve"),
                "deny": self._t("v_deny"),
                "escalate": self._t("v_escalate"),
            }.get(h["verdict"], h["verdict"])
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

        # 7. MCP servers table (filtered by MCP tool / server search)
        mcp_snaps = self.mcp_mgr.snapshot()
        self.nb.tab(self.tab_mcp, text=self._t("tab_mcp", n=len(mcp_snaps)))
        mcp_q = self.mcp_tool_search_var.get().strip().lower() if hasattr(self, "mcp_tool_search_var") else ""
        mcp_sel = set(self.mcp_tree.selection())
        for item in self.mcp_tree.get_children():
            self.mcp_tree.delete(item)
        m_idx = 0
        for s in mcp_snaps:
            cfg_s = s["config"]
            rt_s = s["runtime"]
            sid = cfg_s["id"]
            tools_all = rt_s.get("tools") or []
            matched_tools = []
            if mcp_q:
                matched_tools = [
                    t for t in tools_all
                    if mcp_q in str(t.get("name") or "").lower()
                    or mcp_q in str(t.get("description") or "").lower()
                ]
                srv_match = (
                    mcp_q in sid.lower()
                    or mcp_q in str(cfg_s.get("description") or "").lower()
                )
                if not srv_match and not matched_tools:
                    continue
            st_txt = self._t("mcp_st_on") if cfg_s.get("enabled", True) else self._t("mcp_st_off")
            appr_txt = (
                self._t("mcp_appr_trusted_short")
                if cfg_s.get("approval") == "trusted"
                else self._t("mcp_appr_ask_short")
            )
            if cfg_s["transport"] == "http":
                conn_txt = "Streamable HTTP"
            else:
                conn_txt = (
                    (self._t("mcp_conn_ka_on") if s["connected"] else self._t("mcp_conn_ka_idle"))
                    if cfg_s.get("keep_alive", True)
                    else self._t("mcp_conn_oneshot")
                )
            rt_state = rt_s.get("status", "idle")
            if rt_state == "ready":
                shown_tools = matched_tools if (mcp_q and matched_tools) else tools_all
                t_names = ", ".join(t["name"] for t in shown_tools[:4])
                probe_txt = self._t(
                    "mcp_probe_ready",
                    n=len(tools_all),
                    ms=rt_s.get("latency_ms", 0),
                    names=t_names,
                )
            elif rt_state == "error":
                probe_txt = self._t("mcp_probe_err", err=rt_s.get("error", "")[:60])
            elif rt_state == "disabled":
                probe_txt = self._t("st_disabled")
            else:
                probe_txt = self._t("mcp_probe_unprobed")
            self.mcp_tree.insert(
                "",
                "end",
                iid=sid,
                tags=("odd" if m_idx % 2 else "even",),
                values=(st_txt, sid, cfg_s["transport"], appr_txt, conn_txt, probe_txt),
            )
            m_idx += 1
            if sid in mcp_sel:
                self.mcp_tree.selection_add(sid)
        if self.mcp_tree.selection():
            self._populate_inspector_for_server(self.mcp_tree.selection()[0])

        # 8. Audit Logs tab (lazy refresh only when dirty)
        self.refresh_audit_view(force=False)

    # ---- System Tray & Close Preference Management ----

    def _build_tray_tooltip(self) -> str:
        if self.daemon.paused:
            return self._t("tray_tip_paused", app=APP_DISPLAY_NAME)
        ws_cnt = len(self.daemon.current_workspaces())
        return self._t("tray_tip_running", app=APP_DISPLAY_NAME, ws=ws_cnt)

    def _build_tray_menu_labels(self) -> Dict[str, Any]:
        return {
            "open": self._t("tray_menu_open"),
            "pause": self._t("tray_menu_resume") if self.daemon.paused else self._t("tray_menu_pause"),
            "show_reset_close": self.close_action != "ask",
            "reset_close": self._t("tray_menu_reset_close"),
            "exit": self._t("tray_menu_exit"),
        }

    def _refresh_footer_close_badge(self) -> None:
        if hasattr(self, "footer_close_pref_btn") and self.footer_close_pref_btn.winfo_exists():
            if self.close_action == "minimize":
                self.footer_close_pref_btn.configure(text=self._t("footer_close_pref_min"))
                if not self.footer_close_pref_btn.winfo_ismapped():
                    self.footer_close_pref_btn.pack(side="left", padx=(self._px(12), 0))
            elif self.close_action == "exit":
                self.footer_close_pref_btn.configure(text=self._t("footer_close_pref_exit"))
                if not self.footer_close_pref_btn.winfo_ismapped():
                    self.footer_close_pref_btn.pack(side="left", padx=(self._px(12), 0))
            else:
                self.footer_close_pref_btn.configure(text="")
                self.footer_close_pref_btn.pack_forget()
        if hasattr(self, "btn_reset_close_pref") and self.btn_reset_close_pref.winfo_exists():
            self.btn_reset_close_pref.configure(state="normal" if self.close_action != "ask" else "disabled")

    def set_close_preference(self, action: str, persist: bool = True) -> None:
        norm = action if action in ("ask", "minimize", "exit") else "ask"
        self.close_action = norm
        if isinstance(self.daemon.cfg, dict):
            self.daemon.cfg["close_action"] = norm
        if persist and self.daemon.config_path:
            cfg_path: Path = self.daemon.config_path
            try:
                existing: Dict[str, Any] = {}
                if cfg_path.is_file():
                    existing = json.loads(cfg_path.read_text(encoding="utf-8", errors="replace"))
                existing["close_action"] = norm
                tmp = cfg_path.with_name(cfg_path.name + ".tmp")
                tmp.write_text(json.dumps(existing, ensure_ascii=False, indent=2), encoding="utf-8")
                tmp.replace(cfg_path)
            except Exception:
                pass
        self._refresh_footer_close_badge()

    def reset_close_preference(self) -> None:
        self.set_close_preference("ask", persist=True)
        self.enqueue_log(self._t("log_close_pref_reset"))

    def _on_root_unmap(self, event) -> None:
        """Intercept titlebar minimize (`iconic`) and retract cleanly into the system tray."""
        if event.widget is not self.root or self._closing or self._in_tray:
            return
        try:
            if self.root.state() == "iconic":
                self.root.after(10, self.minimize_to_tray)
        except Exception:
            pass

    def minimize_to_tray(self) -> None:
        if self._closing:
            return
        if self._close_dlg is not None and self._close_dlg.winfo_exists():
            self._close_dlg.destroy()
            self._close_dlg = None
        self._in_tray = True
        try:
            self.root.withdraw()
        except Exception:
            pass
        self.enqueue_log(self._t("log_min_to_tray"))
        if self.tray is not None:
            self.tray.update_tooltip()
            if not self._shown_tray_balloon:
                self._shown_tray_balloon = True
                self.tray.show_balloon(
                    self._t("tray_balloon_title", app=APP_DISPLAY_NAME),
                    self._t("tray_balloon_msg"),
                )

    def restore_from_tray(self) -> None:
        if self._closing:
            return
        self._in_tray = False
        try:
            self.root.deiconify()
            self.root.state("normal")
            self.root.lift()
            self.root.focus_force()
        except Exception:
            pass
        self.mark_dirty()

    def _on_window_close_button(self) -> None:
        """Handle clicking the window `X` button according to user preference."""
        if self.close_action == "minimize":
            self.minimize_to_tray()
            return
        if self.close_action == "exit":
            self.quit_app()
            return
        self._show_close_confirm_dialog()

    def _show_close_confirm_dialog(self) -> None:
        if self._close_dlg is not None and self._close_dlg.winfo_exists():
            self._close_dlg.lift()
            self._close_dlg.focus_force()
            return

        dlg = tk.Toplevel(self.root)
        self._close_dlg = dlg
        dlg.title(self._t("close_dlg_title", app=APP_DISPLAY_NAME))
        if self._icon_img is not None:
            try:
                dlg.iconphoto(False, self._icon_img)
            except Exception:
                pass
        dlg.transient(self.root)
        dlg.grab_set()
        dlg.resizable(False, False)
        dlg.configure(bg="#ffffff")

        box = tk.Frame(dlg, bg="#ffffff", padx=self._px(20), pady=self._px(16))
        box.pack(fill="both", expand=True)

        remember_var = tk.BooleanVar(value=False)
        self._close_remember_var = remember_var

        def _choose(choice: str) -> None:
            remember = bool(remember_var.get())
            if dlg.winfo_exists():
                dlg.destroy()
            self._close_dlg = None
            if choice == "minimize":
                if remember:
                    self.set_close_preference("minimize", persist=True)
                self.minimize_to_tray()
            elif choice == "exit":
                if remember:
                    self.set_close_preference("exit", persist=True)
                self.quit_app()

        dlg.protocol("WM_DELETE_WINDOW", lambda: _choose("cancel"))
        dlg.bind("<Escape>", lambda _e: _choose("cancel"))

        # Pack bottom buttons FIRST so they are never clipped
        btns = tk.Frame(box, bg="#ffffff")
        btns.pack(side="bottom", fill="x", pady=(self._px(14), 0))

        ttk.Button(btns, text=self._t("btn_cancel"), command=lambda: _choose("cancel")).pack(
            side="right", padx=(self._px(8), 0)
        )
        tk.Button(
            btns,
            text=self._t("close_btn_minimize"),
            bg="#2563eb",
            fg="#ffffff",
            activebackground="#1d4ed8",
            activeforeground="#ffffff",
            relief="flat",
            font=("Microsoft YaHei UI", 9, "bold"),
            padx=14,
            pady=6,
            cursor="hand2",
            command=lambda: _choose("minimize"),
        ).pack(side="left", padx=(0, self._px(8)))

        tk.Button(
            btns,
            text=self._t("close_btn_exit"),
            bg="#dc2626",
            fg="#ffffff",
            activebackground="#b91c1c",
            activeforeground="#ffffff",
            relief="flat",
            font=("Microsoft YaHei UI", 9, "bold"),
            padx=14,
            pady=6,
            cursor="hand2",
            command=lambda: _choose("exit"),
        ).pack(side="left")

        msg_lbl = tk.Label(
            box,
            text=self._t("close_dlg_msg"),
            bg="#ffffff",
            fg="#0f172a",
            anchor="w",
            justify="left",
            wraplength=self._px(440),
            font=("Microsoft YaHei UI", 9),
        )
        msg_lbl.pack(side="top", fill="x", pady=(0, self._px(12)))

        chk = ttk.Checkbutton(box, text=self._t("close_dlg_remember"), variable=remember_var)
        chk.pack(side="top", anchor="w")

        dlg.update_idletasks()
        req_w = max(self._px(480), box.winfo_reqwidth() + self._px(8))
        req_h = max(self._px(185), box.winfo_reqheight() + self._px(8))
        try:
            rx = self.root.winfo_rootx() + max(20, (self.root.winfo_width() - req_w) // 2)
            ry = self.root.winfo_rooty() + max(20, (self.root.winfo_height() - req_h) // 2)
        except Exception:
            rx, ry = 200, 200
        dlg.geometry(f"{req_w}x{req_h}+{max(20, rx)}+{max(20, ry)}")
        dlg.lift()
        dlg.focus_force()

    def quit_app(self) -> None:
        if self._closing:
            return
        self._closing = True
        if self._close_dlg is not None and self._close_dlg.winfo_exists():
            try:
                self._close_dlg.destroy()
            except Exception:
                pass
            self._close_dlg = None
        if self.tray is not None:
            self.tray.stop()
            self.tray = None
        self.popup.close()
        self.daemon.stop()
        try:
            self.root.destroy()
        except Exception:
            pass

    def _on_close(self) -> None:
        self.quit_app()

    def run(self) -> None:
        self.root.mainloop()
