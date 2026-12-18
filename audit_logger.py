#!/usr/bin/env python3
"""Daily JSONL Audit Logger for Gemini Desktop Bridge (Commands + MCP).

Stores daily audit logs under `<data_dir>/logs/`:
    <data_dir>/logs/commands/YYYY-MM-DD.jsonl
    <data_dir>/logs/mcp/YYYY-MM-DD.jsonl

Default `<data_dir>` is `%USERPROFILE%\\.gemini-desktop-bridge` (alongside `.gemini`).
Retention policy: daily rotation with automatic cleanup capped at 180 days (half a year).
Pure Python standard library, thread-safe, with automatic secret redaction.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

DEFAULT_RETENTION_DAYS = 180
MAX_RETENTION_DAYS = 180
MAX_FIELD_CHARS = 2000

VALID_CATEGORIES = ("commands", "mcp")

_DATE_STEM_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SECRET_KEY_RE = re.compile(
    r"(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|CREDENTIAL|PRIVATE_?KEY|COOKIE|BEARER)",
    re.IGNORECASE,
)
_INLINE_SECRET_PATTERNS = [
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE), r"\1***"),
    (re.compile(r"\b(sk-[A-Za-z0-9_-]{8,})\b"), "***"),
    (re.compile(r"\b(AIza[0-9A-Za-z_-]{16,})\b"), "***"),
    (re.compile(r"\b(ghp_[A-Za-z0-9]{16,})\b"), "***"),
    (
        re.compile(
            r"((?:api[_-]?key|token|secret|password|passwd|auth)\s*[=:]\s*)([^\s\"'&,;}{]{4,})",
            re.IGNORECASE,
        ),
        r"\1***",
    ),
]


def clamp_retention_days(days: Any) -> int:
    try:
        val = int(days)
    except (TypeError, ValueError):
        return DEFAULT_RETENTION_DAYS
    return max(1, min(MAX_RETENTION_DAYS, val))


def redact_text(text: Any, max_chars: int = MAX_FIELD_CHARS) -> str:
    if text is None:
        return ""
    s = str(text)
    for pat, repl in _INLINE_SECRET_PATTERNS:
        s = pat.sub(repl, s)
    if max_chars > 0 and len(s) > max_chars:
        return s[:max_chars] + f"...[truncated {len(s) - max_chars} chars]"
    return s


def sanitize_value(value: Any, depth: int = 0, max_chars: int = MAX_FIELD_CHARS) -> Any:
    """Recursively redact sensitive keys/tokens and cap string length for audit logs."""
    if depth > 6:
        return redact_text(str(value), max_chars=256)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact_text(value, max_chars=max_chars)
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for idx, (k, v) in enumerate(value.items()):
            if idx >= 60:
                out["..."] = f"[{len(value) - 60} more keys truncated]"
                break
            ks = str(k)
            if _SECRET_KEY_RE.search(ks):
                out[ks] = "***"
            else:
                out[ks] = sanitize_value(v, depth=depth + 1, max_chars=max_chars)
        return out
    if isinstance(value, (list, tuple)):
        items = [sanitize_value(v, depth=depth + 1, max_chars=max_chars) for v in value[:40]]
        if len(value) > 40:
            items.append(f"...[{len(value) - 40} more items truncated]")
        return items
    return redact_text(str(value), max_chars=max_chars)


def summarize_result(result: Any, max_chars: int = 600) -> str:
    """Build a concise redacted summary string for MCP tool results."""
    if result is None:
        return ""
    try:
        sanitized = sanitize_value(result, max_chars=max_chars)
        if isinstance(sanitized, str):
            text = sanitized
        else:
            text = json.dumps(sanitized, ensure_ascii=False)
    except Exception:
        text = redact_text(str(result), max_chars=max_chars)
    if len(text) > max_chars:
        return text[:max_chars] + f"...[+{len(text) - max_chars} chars]"
    return text


class AuditLogger:
    """Thread-safe daily JSONL audit logger with automatic 180-day retention cleanup."""

    def __init__(
        self,
        data_dir: Path,
        retention_days: int = DEFAULT_RETENTION_DAYS,
        on_entry: Optional[Callable[[str, Dict[str, Any]], None]] = None,
        log_fn: Optional[Callable[[str], None]] = None,
        today_fn: Optional[Callable[[], datetime.date]] = None,
    ):
        self._lock = threading.RLock()
        self.data_dir = Path(data_dir).expanduser().resolve()
        self.logs_dir = self.data_dir / "logs"
        self.commands_dir = self.logs_dir / "commands"
        self.mcp_dir = self.logs_dir / "mcp"
        self.retention_days = clamp_retention_days(retention_days)
        self._on_entry = on_entry
        self._log_fn = log_fn
        self._today_fn = today_fn or datetime.date.today
        self._last_cleanup_date: Optional[str] = None

        self._ensure_dirs()
        self.cleanup_expired_logs()

    def _ensure_dirs(self) -> None:
        self.commands_dir.mkdir(parents=True, exist_ok=True)
        self.mcp_dir.mkdir(parents=True, exist_ok=True)

    def _emit_log(self, msg: str) -> None:
        if self._log_fn:
            try:
                self._log_fn(msg)
            except Exception:
                pass

    def set_on_entry(self, fn: Optional[Callable[[str, Dict[str, Any]], None]]) -> None:
        with self._lock:
            self._on_entry = fn

    def set_retention_days(self, days: int) -> int:
        with self._lock:
            self.retention_days = clamp_retention_days(days)
            self.cleanup_expired_logs()
            return self.retention_days

    def category_dir(self, category: str) -> Path:
        if category == "commands":
            return self.commands_dir
        if category == "mcp":
            return self.mcp_dir
        raise ValueError(f"Unsupported audit category: {category!r}")

    def _today(self) -> datetime.date:
        return self._today_fn()

    def _maybe_daily_cleanup(self, today: datetime.date) -> None:
        today_str = today.isoformat()
        if self._last_cleanup_date != today_str:
            self.cleanup_expired_logs(today=today)

    def cleanup_expired_logs(self, today: Optional[datetime.date] = None) -> int:
        """Delete daily `.jsonl` files older than `self.retention_days` (max 180 days)."""
        ref_today = today or self._today()
        removed = 0
        with self._lock:
            self._ensure_dirs()
            for cat in VALID_CATEGORIES:
                cdir = self.category_dir(cat)
                for path in list(cdir.glob("*.jsonl")):
                    stem = path.stem
                    if not _DATE_STEM_RE.match(stem):
                        continue
                    try:
                        fdate = datetime.date.fromisoformat(stem)
                    except ValueError:
                        continue
                    age_days = (ref_today - fdate).days
                    if age_days >= self.retention_days:
                        try:
                            path.unlink()
                            removed += 1
                        except OSError:
                            pass
            self._last_cleanup_date = ref_today.isoformat()
        if removed > 0:
            self._emit_log(f"[audit] pruned {removed} expired log file(s) (retention={self.retention_days}d)")
        return removed

    def _append_record(self, category: str, record: Dict[str, Any]) -> Dict[str, Any]:
        today = self._today()
        date_str = today.isoformat()
        line = json.dumps(record, ensure_ascii=False) + "\n"
        with self._lock:
            self._ensure_dirs()
            self._maybe_daily_cleanup(today)
            target = self.category_dir(category) / f"{date_str}.jsonl"
            try:
                with target.open("a", encoding="utf-8") as fh:
                    fh.write(line)
            except OSError as exc:
                self._emit_log(f"[audit] write failed ({target}): {exc}")
            cb = self._on_entry
        if cb is not None:
            try:
                cb(category, dict(record))
            except Exception:
                pass
        return record

    def log_command(
        self,
        *,
        session_id: str,
        workspace: str,
        source: str,
        command: str,
        approved: bool,
        stage: str,
        risk_level: str = "medium",
        reason: str = "",
        rule_id: Optional[str] = None,
        cwd: str = "",
        tool: str = "run_command",
        exit_code: Optional[int] = None,
        elapsed_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        now_dt = datetime.datetime.now().astimezone()
        record: Dict[str, Any] = {
            "ts": now_dt.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "date": self._today().isoformat(),
            "time": now_dt.strftime("%H:%M:%S"),
            "category": "commands",
            "session_id": str(session_id or ""),
            "workspace": str(workspace or ""),
            "source": str(source or "shell"),
            "tool": str(tool or "run_command"),
            "command": redact_text(command, max_chars=MAX_FIELD_CHARS),
            "cwd": str(cwd or ""),
            "approved": bool(approved),
            "stage": str(stage or ""),
            "risk_level": str(risk_level or "medium"),
            "reason": redact_text(reason, max_chars=500),
            "rule_id": rule_id,
            "exit_code": exit_code,
            "elapsed_ms": elapsed_ms,
        }
        return self._append_record("commands", record)

    def log_mcp(
        self,
        *,
        session_id: str,
        workspace: str,
        request_id: str,
        tool: str,
        server: str = "",
        mcp_tool: str = "",
        arguments: Any = None,
        ok: bool = True,
        stage: str = "trusted",
        elapsed_ms: int = 0,
        error: Optional[str] = None,
        result: Any = None,
        source: str = "bus",
    ) -> Dict[str, Any]:
        now_dt = datetime.datetime.now().astimezone()
        record: Dict[str, Any] = {
            "ts": now_dt.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "date": self._today().isoformat(),
            "time": now_dt.strftime("%H:%M:%S"),
            "category": "mcp",
            "source": str(source or "bus"),
            "session_id": str(session_id or ""),
            "workspace": str(workspace or ""),
            "request_id": str(request_id or ""),
            "tool": str(tool or ""),
            "server": str(server or ""),
            "mcp_tool": str(mcp_tool or ""),
            "arguments": sanitize_value(arguments, max_chars=800) if arguments is not None else {},
            "ok": bool(ok),
            "stage": str(stage or "trusted"),
            "elapsed_ms": int(elapsed_ms or 0),
            "error": redact_text(error, max_chars=600) if error else None,
            "result_summary": summarize_result(result, max_chars=600) if result is not None else "",
        }
        return self._append_record("mcp", record)

    # ---- Query API (for GUI viewer & diagnostics) ----

    def list_dates(self, category: str) -> List[str]:
        with self._lock:
            cdir = self.category_dir(category)
            if not cdir.is_dir():
                return []
            dates = [p.stem for p in cdir.glob("*.jsonl") if _DATE_STEM_RE.match(p.stem)]
        dates.sort(reverse=True)
        return dates

    def read_entries(
        self,
        category: str,
        date_str: Optional[str] = None,
        keyword: str = "",
        limit: int = 500,
    ) -> List[Dict[str, Any]]:
        target_date = (date_str or "").strip() or self._today().isoformat()
        if not _DATE_STEM_RE.match(target_date):
            return []
        path = self.category_dir(category) / f"{target_date}.jsonl"
        if not path.is_file():
            return []

        kw = (keyword or "").strip().lower()
        entries: List[Dict[str, Any]] = []
        with self._lock:
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                return []

        for raw in reversed(lines):
            raw = raw.strip()
            if not raw:
                continue
            if kw and kw not in raw.lower():
                continue
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    entries.append(obj)
            except json.JSONDecodeError:
                continue
            if limit > 0 and len(entries) >= limit:
                break
        return entries

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            cmd_files = [p for p in self.commands_dir.glob("*.jsonl") if _DATE_STEM_RE.match(p.stem)]
            mcp_files = [p for p in self.mcp_dir.glob("*.jsonl") if _DATE_STEM_RE.match(p.stem)]
            total_bytes = 0
            for p in cmd_files + mcp_files:
                try:
                    total_bytes += p.stat().st_size
                except OSError:
                    pass
        return {
            "data_dir": str(self.data_dir),
            "logs_dir": str(self.logs_dir),
            "retention_days": self.retention_days,
            "command_days": len(cmd_files),
            "mcp_days": len(mcp_files),
            "total_size_bytes": total_bytes,
        }
