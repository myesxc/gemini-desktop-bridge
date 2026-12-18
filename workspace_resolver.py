#!/usr/bin/env python3
"""Resolve Gemini Desktop session IDs (`c_*`) and user-selected workspace folders.

Gemini Desktop stores per-conversation connected folders in:
    %LOCALAPPDATA%\\Gemini\\connected_folders.json

Meanwhile, each chat's file side-channel lives at:
    %USERPROFILE%\\.gemini\\tasks\\<account>\\c_<chatId>\\workspace

This module bridges the two so:
1. UI tables, popups, and audit logs display `c_<chatId>` as the Session ID and
   the real Gemini-selected folder(s) as the Workspace Path (or empty string `""`
   when no folder is selected for that chat, rather than the internal temp dir).
2. `bridge.py` (`list_dir`, `read_file`, `run_command`), `interactive_shell.py`
   (initial ConPTY `cwd`), and `auto_reviewer.py` ("代我审核" authorized roots)
   automatically treat the Gemini-selected folders as the session's workspace.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def default_connected_folders_file() -> Path:
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        base = Path(local_app_data)
    else:
        base = Path.home() / "AppData" / "Local"
    return base / "Gemini" / "connected_folders.json"


def extract_session_info(internal_workspace: Path) -> Tuple[str, str]:
    """Extract `(session_id, account)` from `.../<account>/c_<id>/workspace`.

    For non-standard `--test-workspace` paths, returns `(dir_name, "")`.
    """
    p = Path(internal_workspace)
    if p.name.lower() == "workspace" and p.parent.name.startswith("c_"):
        session_id = p.parent.name
        account = p.parent.parent.name if p.parent.parent != p.parent else ""
        return session_id, account
    if p.name.startswith("c_"):
        account = p.parent.name if p.parent != p else ""
        return p.name, account
    return p.name, ""


def _collect_by_chat_nodes(obj: Any) -> List[Dict[str, Any]]:
    """Recursively locate all dict nodes containing a `byChat` mapping."""
    found: List[Dict[str, Any]] = []
    if isinstance(obj, dict):
        if isinstance(obj.get("byChat"), dict):
            found.append(obj)
        for v in obj.values():
            if isinstance(v, (dict, list)):
                found.extend(_collect_by_chat_nodes(v))
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
                found.extend(_collect_by_chat_nodes(item))
    return found


class GeminiWorkspaceResolver:
    """Mtime-cached reader for `%LOCALAPPDATA%\\Gemini\\connected_folders.json`."""

    def __init__(self, config_file: Optional[Path] = None):
        self._lock = threading.RLock()
        self._explicit_file = Path(os.path.expandvars(str(config_file))).expanduser() if config_file else None
        self._cached_sig: Optional[Tuple[int, int]] = None
        self._cached_nodes: List[Dict[str, Any]] = []

    @property
    def config_file(self) -> Path:
        return self._explicit_file or default_connected_folders_file()

    def set_config_file(self, path: Optional[Path]) -> None:
        with self._lock:
            self._explicit_file = Path(os.path.expandvars(str(path))).expanduser() if path else None
            self._cached_sig = None
            self._cached_nodes = []

    def _reload_if_changed(self) -> List[Dict[str, Any]]:
        path = self.config_file
        with self._lock:
            try:
                st = path.stat()
                sig = (st.st_mtime_ns, st.st_size)
            except OSError:
                self._cached_sig = None
                self._cached_nodes = []
                return []

            if self._cached_sig == sig:
                return self._cached_nodes

            try:
                raw = json.loads(path.read_text(encoding="utf-8", errors="replace"))
                nodes = _collect_by_chat_nodes(raw)
            except Exception:
                nodes = []

            self._cached_sig = sig
            self._cached_nodes = nodes
            return nodes

    def get_configured_folders(self, internal_workspace: Path) -> List[str]:
        """Return user-selected Gemini workspace folder paths for this session, or `[]` if none."""
        session_id, account = extract_session_info(internal_workspace)
        if not session_id:
            return []

        nodes = self._reload_if_changed()
        if not nodes:
            return []

        # 1. Prefer node matching `userAlias` or `alias` == account (e.g. "user1", "user2")
        ordered_nodes: List[Dict[str, Any]] = []
        if account:
            acct_low = account.lower()
            for n in nodes:
                node_alias = str(n.get("userAlias") or n.get("alias") or "").strip().lower()
                if node_alias == acct_low:
                    ordered_nodes.append(n)
        for n in nodes:
            if n not in ordered_nodes:
                ordered_nodes.append(n)

        for node in ordered_nodes:
            by_chat = node.get("byChat")
            if not isinstance(by_chat, dict):
                continue
            if session_id in by_chat:
                raw_dirs = by_chat.get(session_id)
                if isinstance(raw_dirs, list):
                    out: List[str] = []
                    for d in raw_dirs:
                        if isinstance(d, str) and d.strip():
                            norm = str(Path(d.strip()))
                            if norm not in out:
                                out.append(norm)
                    return out
        return []

    def format_display_workspace(self, internal_workspace: Path) -> str:
        """Return display string for UI Workspace column (`""` empty string when unconfigured)."""
        folders = self.get_configured_folders(internal_workspace)
        return " ; ".join(folders) if folders else ""

    def default_exec_cwd(self, internal_workspace: Path) -> Path:
        """Return primary configured folder if it exists on disk, else fall back to internal workspace."""
        for folder in self.get_configured_folders(internal_workspace):
            p = Path(folder)
            if p.is_dir():
                return p.resolve()
        return Path(internal_workspace).resolve()


def read_session_title(internal_workspace: Path) -> str:
    """Read an auto-populated session title from `<ws>/.shell/meta.json` or `<ws>/.mcp/meta.json`."""
    ws = Path(internal_workspace)
    for rel in (Path(".shell") / "meta.json", Path(".mcp") / "meta.json"):
        meta_file = ws / rel
        try:
            if not meta_file.is_file():
                continue
            data = json.loads(meta_file.read_text(encoding="utf-8", errors="replace"))
            if isinstance(data, dict):
                for key in ("title", "session_name", "name"):
                    val = str(data.get(key) or "").strip()
                    if val:
                        return val[:80]
        except Exception:
            continue
    return ""


DEFAULT_RESOLVER = GeminiWorkspaceResolver()
