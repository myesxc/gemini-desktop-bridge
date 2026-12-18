#!/usr/bin/env python3
"""Unified command security policy engine for gemini-desktop-bridge.

Provides:
1. Command Redlines (硬红线拦截): Built-in + user-configurable destructive command
   rules with wrapper peeling (`cmd /c`, `powershell -c/-EncodedCommand`, `bash -c`,
   `python -c`, `node -e`), `cmd.exe` caret (`^`) unescaping, and quote-aware
   compound segment splitting (`&`, `&&`, `||`, `;`, `|`). Redlines NEVER allow
   execution, even under `allow_all` or AI Auto-Review.
2. Command Whitelist (命令白名单): Safe token-prefix, exact, and regex rules.
   Compound commands pass the whitelist ONLY if every segment matches an enabled
   rule and there are no shell redirections or command substitutions.
3. Session Grants (本会话免审) & Persistent Rule Proposals (Codex-style
   BANNED_PREFIX_LIST protection so broad interpreters like `python` or `cmd`
   are never accidentally persisted as wildcard prefixes).
"""

from __future__ import annotations

import base64
import json
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import workspace_resolver

# ---------------------------------------------------------------------------
# Secret redaction for UI / logs / AI Auto-Review prompts
# ---------------------------------------------------------------------------

_SECRET_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"\b(Bearer\s+)[A-Za-z0-9._\-+/=]{12,}", re.IGNORECASE), r"\1[redacted]"),
    (re.compile(r"\b(sk-[A-Za-z0-9_\-]{12,})\b"), "[redacted]"),
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{12,})\b"), "[redacted]"),
    (re.compile(r"\b(AIza[0-9A-Za-z\-_]{20,})\b"), "[redacted]"),
    (re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "[redacted]"),
    (
        re.compile(
            r"\b([A-Z0-9_]*(?:API_KEY|ACCESS_KEY|SECRET_KEY|SECRET|TOKEN|PASSWORD|PASSWD)\s*[:=]\s*)([\"']?)[^\s\"';&|]{6,}\2",
            re.IGNORECASE,
        ),
        r"\1\2[redacted]\2",
    ),
]


def redact_secrets(text: str) -> str:
    out = text or ""
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


# ---------------------------------------------------------------------------
# Built-in Redlines & Banned Prefixes
# ---------------------------------------------------------------------------

DEFAULT_BUILTIN_REDLINES: List[Dict[str, Any]] = [
    {
        "id": "builtin-format",
        "name": "磁盘格式化 (format)",
        "kind": "argv",
        "argv0": "format",
        "args_regex": r".*",
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "builtin-diskpart",
        "name": "分区管理 (diskpart)",
        "kind": "argv",
        "argv0": "diskpart",
        "args_regex": r".*",
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "builtin-bcdedit",
        "name": "系统引导修改 (bcdedit)",
        "kind": "argv",
        "argv0": "bcdedit",
        "args_regex": r".*",
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "builtin-mkfs",
        "name": "文件系统格式化 (mkfs)",
        "kind": "argv_prefix",
        "argv0": "mkfs",
        "args_regex": r".*",
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "builtin-cipher-wipe",
        "name": "磁盘覆写擦除 (cipher /w)",
        "kind": "argv",
        "argv0": "cipher",
        "args_regex": r"(?:^|\s)/w\b",
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "builtin-vssadmin-del",
        "name": "卷影副本删除 (vssadmin delete)",
        "kind": "argv",
        "argv0": "vssadmin",
        "args_regex": r"\bdelete\b",
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "builtin-wbadmin-del",
        "name": "系统备份删除 (wbadmin delete)",
        "kind": "argv",
        "argv0": "wbadmin",
        "args_regex": r"\bdelete\b",
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "builtin-shutdown",
        "name": "系统关机/重启 (shutdown/reboot)",
        "kind": "argv_in",
        "argv0_list": ["shutdown", "reboot", "restart-computer", "stop-computer"],
        "args_regex": r".*",
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "builtin-reg-write",
        "name": "注册表破坏性写入/删除/导出凭据 (reg delete/import/save)",
        "kind": "argv",
        "argv0": "reg",
        "args_regex": r"^(?:delete|import|restore|save|load)\b",
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "builtin-rm-root",
        "name": "危险递归强删 (rm -rf 根/主目录/通配)",
        "kind": "argv",
        "argv0": "rm",
        "args_regex": r"(?=.*(?:-[a-z]*r|--recursive))(?=.*(?:-[a-z]*f|--force)).*(?:^|\s)(?:/|\*|~|\.\.|[a-z]:[\\/]?)(?:\s|$)",
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "builtin-rd-critical",
        "name": "危险目录树强删 (rd/rmdir /s /q 根或系统/用户主目录)",
        "kind": "argv_in",
        "argv0_list": ["rd", "rmdir"],
        "args_regex": r"(?=.*?/s\b)(?=.*?/q\b).*(?:^|\s)(?:[a-z]:[\\/]?|[\\/]|%systemroot%|%windir%|%userprofile%|c:[\\/]windows|c:[\\/]program\s*files|c:[\\/]users[\\/][^\\/\s]+[\\/]?)(?:\s|$)",
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "builtin-del-critical",
        "name": "全盘/系统目录强制批量删除 (del/erase /f /s /q 根或系统目录)",
        "kind": "argv_in",
        "argv0_list": ["del", "erase"],
        "args_regex": r"(?=.*?/[fs]\b).*(?:^|\s)(?:[a-z]:[\\/]\*?[\\/]?|c:[\\/]windows|c:[\\/]system32|%systemroot%|%windir%)(?:\s|[\\/]|$)",
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "builtin-ps-remove-critical",
        "name": "PowerShell 危险目录强删 (Remove-Item -Recurse -Force 关键路径)",
        "kind": "argv_in",
        "argv0_list": ["remove-item", "ri"],
        "args_regex": r"(?=.*-(?:r|recurse)\b)(?=.*-(?:fo|force)\b).*(?:^|\s)(?:[a-z]:[\\/]?|[\\/]|~|\$home|\$env:userprofile|\$env:windir|c:[\\/]windows)(?:\s|$)",
        "enabled": True,
        "builtin": True,
    },
]

BANNED_PREFIX_LIST: Tuple[Tuple[str, ...], ...] = (
    ("cmd",),
    ("cmd", "/c"),
    ("cmd", "/k"),
    ("powershell",),
    ("powershell", "-command"),
    ("powershell", "-c"),
    ("powershell", "-encodedcommand"),
    ("powershell", "-e"),
    ("powershell", "-ec"),
    ("powershell", "-file"),
    ("powershell", "-f"),
    ("pwsh",),
    ("pwsh", "-command"),
    ("pwsh", "-c"),
    ("pwsh", "-encodedcommand"),
    ("pwsh", "-file"),
    ("bash",),
    ("bash", "-c"),
    ("bash", "-lc"),
    ("sh",),
    ("sh", "-c"),
    ("zsh",),
    ("zsh", "-c"),
    ("python",),
    ("python", "-c"),
    ("python", "-"),
    ("python3",),
    ("python3", "-c"),
    ("py",),
    ("py", "-3"),
    ("node",),
    ("node", "-e"),
    ("node", "--eval"),
    ("bun",),
    ("bun", "-e"),
    ("bun", "run"),
    ("deno",),
    ("deno", "eval"),
    ("perl",),
    ("perl", "-e"),
    ("ruby",),
    ("ruby", "-e"),
    ("sudo",),
    ("env",),
    ("git",),
    ("npm",),
    ("npm", "run"),
    ("pnpm",),
    ("pnpm", "run"),
    ("yarn",),
    ("yarn", "run"),
    ("npx",),
    ("cargo",),
    ("docker",),
    ("kubectl",),
    ("rm",),
    ("del",),
    ("erase",),
    ("rd",),
    ("rmdir",),
    ("remove-item",),
    ("ri",),
    ("format",),
    ("mkfs",),
    ("shutdown",),
    ("reboot",),
    ("taskkill",),
    ("kill",),
    ("reg",),
    ("diskpart",),
    ("bcdedit",),
    ("vssadmin",),
)

NEVER_ALLOW_HEADS = {
    "rm",
    "del",
    "erase",
    "rd",
    "rmdir",
    "remove-item",
    "ri",
    "format",
    "mkfs",
    "shutdown",
    "reboot",
    "diskpart",
    "bcdedit",
    "vssadmin",
}

SCRIPT_EVAL_BINARIES = {
    "python",
    "python3",
    "py",
    "node",
    "nodejs",
    "deno",
    "bun",
    "perl",
    "ruby",
    "php",
    "lua",
}

SCRIPT_EVAL_FLAGS = {"-c", "-e", "--eval", "-r", "-", "eval"}

SUBCOMMAND_DISPATCHERS = {
    "git",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "cargo",
    "docker",
    "kubectl",
    "go",
    "dotnet",
    "gh",
    "pip",
    "pip3",
    "uv",
    "winget",
    "choco",
}

WRAPPER_DEPTH_LIMIT = 8

_HIGH_RISK_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"\b(?:rm|del|erase|rd|rmdir|remove-item)\b", re.IGNORECASE), "包含文件/目录删除操作"),
    (re.compile(r"\btaskkill\b|\bstop-process\b|\bkill\b", re.IGNORECASE), "包含进程终止操作"),
    (re.compile(r"\breg\b|\bnew-itemproperty\b|\bset-itemproperty\b", re.IGNORECASE), "包含注册表访问或修改"),
    (re.compile(r"\b(?:curl|wget|invoke-webrequest|iwr|invoke-restmethod|irm|bitsadmin|certutil)\b", re.IGNORECASE), "包含外部网络请求或下载工具"),
    (re.compile(r"\b(?:iex|invoke-expression)\b", re.IGNORECASE), "包含动态代码执行 (Invoke-Expression)"),
    (re.compile(r"\b(?:net\s+user|net\s+localgroup|icacls|takeown|schtasks|sc\s+)\b", re.IGNORECASE), "包含系统权限/计划任务/服务变更"),
    (re.compile(r"(?:c:[\\/]windows|c:[\\/]program\s*files|%systemroot%|%windir%|\.ssh|\.aws|\.gnupg)", re.IGNORECASE), "涉及系统核心目录或敏感凭据路径"),
    (re.compile(r"-(?:enc|encodedcommand)\b", re.IGNORECASE), "包含 Base64 编码混淆的 PowerShell 参数"),
]

_INLINE_DANGER_PY_NODE_RE = re.compile(
    r"\b(?:shutil\.rmtree|os\.remove|os\.unlink|os\.rmdir|fs\.rmSync|fs\.rmdirSync|child_process|subprocess\.(?:run|Popen|call))\b"
)


# ---------------------------------------------------------------------------
# Command parsing, caret unescaping, wrapper peeling & segment analysis
# ---------------------------------------------------------------------------


def norm_argv0(token: str) -> str:
    cleaned = token.strip().strip("\"'")
    base = re.split(r"[\\/]", cleaned)[-1] if cleaned else ""
    if base.lower().endswith(".exe") or base.lower().endswith(".cmd") or base.lower().endswith(".bat"):
        base = base[:-4]
    return base.lower()


def strip_cmd_carets_outside_quotes(raw: str) -> str:
    """Remove cmd.exe `^` escape characters outside quotes so `f^o^r^m^a^t` cannot bypass redlines."""
    out: List[str] = []
    in_dq = False
    in_sq = False
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            out.append(ch)
            i += 1
        elif ch == "'" and not in_dq:
            in_sq = not in_sq
            out.append(ch)
            i += 1
        elif ch == "^" and not in_dq and not in_sq:
            if i + 1 < n:
                out.append(raw[i + 1])
                i += 2
            else:
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def tokenize_top_level(raw: str) -> List[Tuple[str, int, int]]:
    """Quote-aware top-level tokenizer returning [(token_text, start, end), ...]."""
    out: List[Tuple[str, int, int]] = []
    i = 0
    n = len(raw)
    while i < n:
        while i < n and raw[i].isspace():
            i += 1
        if i >= n:
            break
        start = i
        buf: List[str] = []
        while i < n and not raw[i].isspace():
            ch = raw[i]
            if ch in ("'", '"'):
                q = ch
                i += 1
                while i < n:
                    c = raw[i]
                    if c == q:
                        i += 1
                        break
                    if c == "\\" and q == '"' and i + 1 < n and raw[i + 1] in ('"', "\\"):
                        buf.append(raw[i + 1])
                        i += 2
                        continue
                    buf.append(c)
                    i += 1
            else:
                buf.append(ch)
                i += 1
        out.append(("".join(buf), start, i))
    return out


def split_shell_segments(raw: str) -> Tuple[List[str], bool, bool]:
    """Split command by `&`, `&&`, `||`, `;`, `|`, `\n` outside quotes.

    Preserves file-descriptor redirections like `2>&1` or `1>&2` without splitting on `&`.
    Returns `(segments, has_backtick_or_subshell, unterminated_quote)`.
    """
    segments: List[str] = []
    cur: List[str] = []
    state = "none"  # none | sq | dq | bt
    has_sub = False
    i = 0
    n = len(raw)

    def flush() -> None:
        s = "".join(cur).strip()
        if s:
            segments.append(s)
        cur.clear()

    while i < n:
        ch = raw[i]
        if state == "none":
            if ch == "'":
                state = "sq"
                cur.append(ch)
                i += 1
            elif ch == '"':
                state = "dq"
                cur.append(ch)
                i += 1
            elif ch == "`":
                state = "bt"
                has_sub = True
                cur.append(ch)
                i += 1
            elif ch == "$" and i + 1 < n and raw[i + 1] in ("(", "{"):
                has_sub = True
                cur.append(ch)
                i += 1
            elif raw.startswith("&&", i) or raw.startswith("||", i):
                flush()
                i += 2
            elif ch in (";", "|", "\n"):
                flush()
                i += 1
            elif ch == "&":
                # Check `2>&1` or `>&2` fd redirect
                prev_char = cur[-1] if cur else ""
                prev2 = "".join(cur[-2:]) if len(cur) >= 2 else ""
                if prev_char in (">", "<") or (len(prev2) == 2 and prev2[0].isdigit() and prev2[1] in (">", "<")):
                    cur.append(ch)
                    i += 1
                else:
                    flush()
                    i += 1
            else:
                cur.append(ch)
                i += 1
        elif state == "sq":
            cur.append(ch)
            if ch == "'":
                state = "none"
            i += 1
        elif state == "dq":
            cur.append(ch)
            if ch == "\\" and i + 1 < n and raw[i + 1] == '"':
                cur.append(raw[i + 1])
                i += 2
                continue
            if ch == "`" or (ch == "$" and i + 1 < n and raw[i + 1] in ("(", "{")):
                has_sub = True
            if ch == '"':
                state = "none"
            i += 1
        else:  # bt
            cur.append(ch)
            if ch == "`":
                state = "none"
            i += 1

    unterminated = state in ("sq", "dq", "bt")
    flush()
    return segments, has_sub, unterminated


def blank_quoted_literals(seg: str) -> Tuple[str, bool]:
    """Replace contents inside single/double quotes with spaces so quoted text
    like `echo "format c:"` does not trigger argv/redirect checks, while returning
    `(bare_text, has_redirect)`.
    """
    bare: List[str] = []
    has_redirect = False
    state = "none"
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if state == "none":
            if ch == "'":
                state = "sq"
                bare.append(" ")
                i += 1
            elif ch == '"':
                state = "dq"
                bare.append(" ")
                i += 1
            else:
                if ch in (">", "<"):
                    has_redirect = True
                bare.append(ch)
                i += 1
        elif state == "sq":
            if ch == "'":
                state = "none"
            bare.append(" ")
            i += 1
        else:
            if ch == "\\" and i + 1 < n and seg[i + 1] == '"':
                bare.append("  ")
                i += 2
                continue
            if ch == '"':
                state = "none"
            bare.append(" ")
            i += 1
    return "".join(bare), has_redirect


def _unwrap_outer_quotes(text: str) -> str:
    s = text.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1]
    return s


def try_peel_wrapper(seg: str) -> Optional[Tuple[str, str]]:
    """If `seg` invokes a shell/script wrapper (`cmd /c`, `powershell -c`, etc.),
    return `(wrapper_kind, inner_text)`.
    """
    toks = tokenize_top_level(seg)
    if len(toks) < 2:
        return None
    b0 = norm_argv0(toks[0][0])
    idx = 1
    # Skip harmless shell flags before `/c` or `-Command`
    if b0 in ("cmd",):
        while idx < len(toks) and toks[idx][0].lower() in ("/d", "/q", "/s", "/e:on", "/v:on"):
            idx += 1
        if idx < len(toks) and toks[idx][0].lower() in ("/c", "/k"):
            return ("shell", _unwrap_outer_quotes(seg[toks[idx][2] :]))
    elif b0 in ("powershell", "pwsh"):
        while idx < len(toks):
            fl = toks[idx][0].lower()
            if fl in ("-noprofile", "-nop", "-noninteractive", "-noni", "-nologo", "-sta", "-mta"):
                idx += 1
                continue
            if fl in ("-executionpolicy", "-ep", "-windowstyle", "-w") and idx + 1 < len(toks):
                idx += 2
                continue
            break
        if idx < len(toks):
            fl = toks[idx][0].lower()
            if fl in ("-command", "-c"):
                return ("shell", _unwrap_outer_quotes(seg[toks[idx][2] :]))
            if fl in ("-encodedcommand", "-enc", "-ec", "-e") and idx + 1 < len(toks):
                b64 = toks[idx + 1][0].strip()
                try:
                    decoded = base64.b64decode(b64).decode("utf-16le", errors="replace")
                    return ("shell", decoded)
                except Exception:
                    return ("opaque_encoded", b64)
    elif b0 in ("bash", "sh", "zsh", "dash"):
        if toks[1][0].lower() in ("-c", "-lc"):
            return ("shell", _unwrap_outer_quotes(seg[toks[1][2] :]))
    elif b0 in ("python", "python3", "py"):
        if toks[1][0].lower() == "-c":
            return ("script", _unwrap_outer_quotes(seg[toks[1][2] :]))
    elif b0 in ("node", "nodejs", "bun"):
        if toks[1][0].lower() in ("-e", "--eval"):
            return ("script", _unwrap_outer_quotes(seg[toks[1][2] :]))
    return None


@dataclass
class SegmentInfo:
    raw: str
    unescaped: str
    argv: List[str]
    norm_head: str
    bare_args: str
    full_args: str
    has_redirect: bool
    is_script_eval: bool = False


@dataclass
class CommandAnalysis:
    raw: str
    segments: List[SegmentInfo] = field(default_factory=list)
    has_shell_meta: bool = False
    has_script_eval: bool = False
    wrapper_depth_exceeded: bool = False
    high_risk_warning: bool = False
    high_risk_reasons: List[str] = field(default_factory=list)


def analyze_command(command: str) -> CommandAnalysis:
    analysis = CommandAnalysis(raw=command)
    reasons: List[str] = []

    def _walk(cmd_text: str, depth: int) -> None:
        if depth > WRAPPER_DEPTH_LIMIT:
            analysis.wrapper_depth_exceeded = True
            return
        unescaped = strip_cmd_carets_outside_quotes(cmd_text)
        segs, has_sub, unterm = split_shell_segments(unescaped)
        if has_sub or unterm:
            analysis.has_shell_meta = True
        for seg in segs:
            peeled = try_peel_wrapper(seg)
            if peeled is not None:
                kind, inner = peeled
                if kind == "shell":
                    _walk(inner, depth + 1)
                    continue
                if kind == "opaque_encoded":
                    analysis.has_shell_meta = True
                    analysis.high_risk_warning = True
                    reasons.append("无法解码的 PowerShell EncodedCommand")
                elif kind == "script":
                    analysis.has_script_eval = True
                    if _INLINE_DANGER_PY_NODE_RE.search(inner):
                        analysis.high_risk_warning = True
                        reasons.append("内联脚本调用了删除或子进程执行 API")
            bare, has_redir = blank_quoted_literals(seg)
            if has_redir or "%" in bare:
                # `%VAR%` in unquoted cmd.exe segment or `>`/`<` redirect
                if has_redir or re.search(r"%[^%\s]+%", bare):
                    analysis.has_shell_meta = True
            toks = tokenize_top_level(seg)
            argv = [t[0] for t in toks]
            head = norm_argv0(argv[0]) if argv else ""
            full_args = seg[toks[0][2] :].strip() if toks else ""
            bare_toks = bare.strip().split()
            bare_args = ""
            if bare_toks:
                first_pos = bare.find(bare_toks[0])
                bare_args = bare[first_pos + len(bare_toks[0]) :].strip()
            is_eval = head in SCRIPT_EVAL_BINARIES and len(argv) >= 2 and argv[1].lower() in SCRIPT_EVAL_FLAGS
            if is_eval:
                analysis.has_script_eval = True
            info = SegmentInfo(
                raw=seg,
                unescaped=seg,
                argv=argv,
                norm_head=head,
                bare_args=bare_args,
                full_args=full_args,
                has_redirect=has_redir,
                is_script_eval=is_eval,
            )
            analysis.segments.append(info)
            for pat, msg in _HIGH_RISK_PATTERNS:
                if pat.search(bare) or (head in ("powershell", "pwsh") and pat.search(seg)):
                    analysis.high_risk_warning = True
                    if msg not in reasons:
                        reasons.append(msg)

    _walk(command, 0)
    analysis.high_risk_reasons = reasons
    return analysis


# ---------------------------------------------------------------------------
# Prefix Validation & Safe Proposal (Codex ExecPolicy style)
# ---------------------------------------------------------------------------


def is_banned_prefix(tokens: Sequence[str]) -> Tuple[bool, str]:
    norm = [norm_argv0(t) if i == 0 else t.strip().lower() for i, t in enumerate(tokens) if t.strip()]
    if not norm:
        return True, "前缀不能为空"
    if norm[0] in NEVER_ALLOW_HEADS:
        return True, f"高危命令 [{norm[0]}] 禁止加入白名单前缀"
    t_tuple = tuple(norm)
    if t_tuple in BANNED_PREFIX_LIST:
        return True, f"前缀 [{' '.join(tokens)}] 过于宽泛或属于解释器，禁止设为通配白名单"
    return False, ""


def propose_safe_whitelist_rule(command: str, analysis: Optional[CommandAnalysis] = None) -> Dict[str, Any]:
    """Propose a safe persistent whitelist rule for the GUI '加入白名单' button.

    Returns:
        {
          "can_persist_prefix": bool,
          "prefix": "git status" | None,
          "can_persist_exact": bool,
          "exact": str,
          "reason": str
        }
    """
    an = analysis or analyze_command(command)
    cleaned_cmd = command.strip()
    if cleaned_cmd.lower().startswith("mcp:"):
        head_tok = cleaned_cmd.split(None, 1)[0]
        return {
            "can_persist_prefix": not an.high_risk_warning,
            "prefix": head_tok if not an.high_risk_warning else None,
            "can_persist_exact": True,
            "exact": cleaned_cmd,
            "reason": f"可记住该 MCP 工具白名单：{head_tok}" if not an.high_risk_warning else "参数含敏感路径或特征，仅可精确匹配或单次放行",
        }
    if an.wrapper_depth_exceeded:
        return {
            "can_persist_prefix": False,
            "prefix": None,
            "can_persist_exact": False,
            "exact": cleaned_cmd,
            "reason": "嵌套包装层数超限，禁止加入白名单",
        }
    if an.has_script_eval:
        return {
            "can_persist_prefix": False,
            "prefix": None,
            "can_persist_exact": not an.high_risk_warning,
            "exact": cleaned_cmd,
            "reason": "内联脚本 (如 python -c / node -e) 禁止按前缀通配放行，仅可精确匹配或本会话放行",
        }
    if an.has_shell_meta or len(an.segments) != 1:
        return {
            "can_persist_prefix": False,
            "prefix": None,
            "can_persist_exact": not an.high_risk_warning,
            "exact": cleaned_cmd,
            "reason": "包含复合管道/重定向/变量展开，禁止按前缀通配放行（防绕过），仅可精确放行单条命令",
        }
    seg = an.segments[0]
    if not seg.argv:
        return {
            "can_persist_prefix": False,
            "prefix": None,
            "can_persist_exact": False,
            "exact": cleaned_cmd,
            "reason": "空命令",
        }
    head = seg.norm_head
    argv = seg.argv
    if head in SUBCOMMAND_DISPATCHERS and len(argv) >= 2 and not argv[1].startswith("-"):
        if head in ("npm", "pnpm", "yarn", "bun") and argv[1].lower() == "run" and len(argv) >= 3 and not argv[2].startswith("-"):
            cand = [head, argv[1].lower(), argv[2]]
        else:
            cand = [head, argv[1].lower()]
    elif head in SCRIPT_EVAL_BINARIES and len(argv) >= 2 and not argv[1].startswith("-"):
        cand = [head, argv[1]]
    else:
        cand = [head]

    banned, why = is_banned_prefix(cand)
    if banned or an.high_risk_warning:
        return {
            "can_persist_prefix": False,
            "prefix": None,
            "can_persist_exact": not an.high_risk_warning and head not in NEVER_ALLOW_HEADS,
            "exact": cleaned_cmd,
            "reason": why or "包含高危风险特征，禁止持久化为前缀白名单",
        }
    return {
        "can_persist_prefix": True,
        "prefix": " ".join(cand),
        "can_persist_exact": True,
        "exact": cleaned_cmd,
        "reason": f"可安全记住命令前缀：{' '.join(cand)}",
    }


# ---------------------------------------------------------------------------
# Policy Engine (Redlines -> Whitelist / Session -> AI Auto-Review -> Human UI)
# ---------------------------------------------------------------------------


@dataclass
class ApprovalVerdict:
    approved: bool
    stage: str  # "redline" | "policy_deny" | "whitelist" | "session" | "policy_allow" | "auto_review" | "human"
    reason: str
    rule_id: Optional[str] = None
    risk_level: str = "medium"


@dataclass
class PendingApprovalTicket:
    ticket_id: str
    source: str  # "shell" | "mcp"
    session_id: str
    workspace: str
    display_workspace: str
    tool: str
    command: str
    redacted_command: str
    cwd: str
    created_at: float
    expires_at: float
    high_risk: bool
    risk_reasons: List[str]
    escalation_note: str
    proposal: Dict[str, Any]
    event: threading.Event = field(default_factory=threading.Event, repr=False)
    decision: Optional[Dict[str, Any]] = None  # {"approved": bool, "scope": "once"|"session"|"always_prefix"|"always_exact"}


def _normalize_whitelist_entries(raw_list: Sequence[Any]) -> List[Dict[str, Any]]:
    """Accept legacy string list (`["dir", "git status"]`) or structured rule dicts."""
    out: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_list or []):
        if isinstance(item, str):
            val = item.strip()
            if not val:
                continue
            out.append(
                {
                    "id": f"wl-{idx + 1}-{abs(hash(val)) % 100000}",
                    "kind": "prefix",
                    "pattern": val,
                    "enabled": True,
                    "note": "",
                }
            )
        elif isinstance(item, dict):
            pat = str(item.get("pattern", "")).strip()
            if not pat:
                continue
            kind = str(item.get("kind", "prefix")).lower()
            if kind not in ("prefix", "exact", "regex"):
                kind = "prefix"
            out.append(
                {
                    "id": str(item.get("id") or f"wl-{uuid.uuid4().hex[:8]}"),
                    "kind": kind,
                    "pattern": pat,
                    "enabled": bool(item.get("enabled", True)),
                    "note": str(item.get("note", "")),
                }
            )
    return out


def _normalize_redline_entries(custom_list: Sequence[Any], disabled_builtin_ids: Sequence[str]) -> List[Dict[str, Any]]:
    disabled = {str(x) for x in (disabled_builtin_ids or [])}
    rules: List[Dict[str, Any]] = []
    for b in DEFAULT_BUILTIN_REDLINES:
        copy_b = dict(b)
        copy_b["enabled"] = b["id"] not in disabled
        rules.append(copy_b)
    for item in custom_list or []:
        if isinstance(item, str):
            pat = item.strip()
            if not pat:
                continue
            rules.append(
                {
                    "id": f"rl-{uuid.uuid4().hex[:8]}",
                    "name": f"自定义红线: {pat}",
                    "kind": "prefix",
                    "pattern": pat,
                    "enabled": True,
                    "builtin": False,
                }
            )
        elif isinstance(item, dict):
            pat = str(item.get("pattern", "")).strip()
            kind = str(item.get("kind", "prefix")).lower()
            if kind not in ("prefix", "substring", "regex"):
                kind = "prefix"
            if not pat:
                continue
            rules.append(
                {
                    "id": str(item.get("id") or f"rl-{uuid.uuid4().hex[:8]}"),
                    "name": str(item.get("name") or f"自定义红线 ({pat})"),
                    "kind": kind,
                    "pattern": pat,
                    "enabled": bool(item.get("enabled", True)),
                    "builtin": False,
                }
            )
    return rules


class PolicyEngine:
    """Thread-safe central command governance engine shared by `.mcp` and `.shell`."""

    def __init__(
        self,
        cfg: Dict[str, Any],
        config_path: Optional[Path] = None,
        auto_reviewer: Any = None,
        interactive_cli_fallback: bool = True,
        on_change: Optional[Callable[[], None]] = None,
        log_fn: Optional[Callable[[str], None]] = None,
        audit_logger: Any = None,
    ):
        self._lock = threading.RLock()
        self.config_path = config_path
        self.auto_reviewer = auto_reviewer
        self.interactive_cli_fallback = interactive_cli_fallback
        self._on_change = on_change
        self._log_fn = log_fn
        self.audit_logger = audit_logger
        override_cf = cfg.get("connected_folders_path") if isinstance(cfg, dict) else None
        self.ws_resolver = (
            workspace_resolver.GeminiWorkspaceResolver(Path(str(override_cf)))
            if override_cf
            else workspace_resolver.DEFAULT_RESOLVER
        )

        self.policy = "ask"
        self.approval_timeout_s = 300.0
        self.whitelist_rules: List[Dict[str, Any]] = []
        self.redline_rules: List[Dict[str, Any]] = []
        self.session_grants: Dict[str, Dict[str, Any]] = {}
        self._pending_tickets: Dict[str, PendingApprovalTicket] = {}
        self._audit_log: List[Dict[str, Any]] = []
        self._gui_presenter: Optional[Callable[[PendingApprovalTicket], None]] = None

        self.load_from_dict(cfg)

    def set_gui_presenter(self, presenter: Optional[Callable[[PendingApprovalTicket], None]]) -> None:
        with self._lock:
            self._gui_presenter = presenter

    def _emit_log(self, msg: str) -> None:
        if self._log_fn:
            try:
                self._log_fn(msg)
            except Exception:
                pass

    def _notify_change(self) -> None:
        cb = self._on_change
        if cb:
            try:
                cb()
            except Exception:
                pass

    def load_from_dict(self, cfg: Dict[str, Any]) -> None:
        with self._lock:
            pol = str(cfg.get("policy", "ask")).lower()
            if pol not in ("ask", "allowlist", "allow_all", "deny_all"):
                pol = "ask"
            self.policy = pol
            try:
                self.approval_timeout_s = max(10.0, float(cfg.get("approval_timeout_s", 300.0)))
            except (TypeError, ValueError):
                self.approval_timeout_s = 300.0
            raw_wl = cfg.get("whitelist_rules")
            if raw_wl is None:
                raw_wl = cfg.get("allowlist", [])
            self.whitelist_rules = _normalize_whitelist_entries(raw_wl)
            self.redline_rules = _normalize_redline_entries(
                cfg.get("redlines", []),
                cfg.get("disabled_builtin_redlines", []),
            )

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
            existing["policy"] = self.policy
            existing["approval_timeout_s"] = self.approval_timeout_s
            existing["whitelist_rules"] = list(self.whitelist_rules)
            # Keep legacy `allowlist` synced with enabled prefix rules for backward compatibility
            existing["allowlist"] = [
                r["pattern"]
                for r in self.whitelist_rules
                if r.get("enabled", True) and r.get("kind") == "prefix"
            ]
            existing["redlines"] = [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "kind": r["kind"],
                    "pattern": r["pattern"],
                    "enabled": r.get("enabled", True),
                }
                for r in self.redline_rules
                if not r.get("builtin")
            ]
            existing["disabled_builtin_redlines"] = [
                r["id"] for r in self.redline_rules if r.get("builtin") and not r.get("enabled", True)
            ]
            if self.auto_reviewer is not None and hasattr(self.auto_reviewer, "export_config"):
                existing["auto_review"] = self.auto_reviewer.export_config()

            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.config_path.with_name(self.config_path.name + f".tmp-{os.getpid()}")
            tmp.write_text(json.dumps(existing, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp, self.config_path)

    # ---- Rule CRUD for GUI ----

    def set_policy(self, policy: str, persist: bool = True) -> None:
        with self._lock:
            if policy in ("ask", "allowlist", "allow_all", "deny_all"):
                self.policy = policy
                if persist:
                    self.save_to_config()
        self._notify_change()

    def add_whitelist_rule(self, kind: str, pattern: str, note: str = "", persist: bool = True) -> Tuple[bool, str]:
        pat = pattern.strip()
        if not pat:
            return False, "规则内容不能为空"
        kind = kind.lower()
        if kind not in ("prefix", "exact", "regex"):
            return False, f"不支持的规则类型: {kind}"
        if kind == "prefix":
            toks = [t[0] for t in tokenize_top_level(pat)]
            banned, why = is_banned_prefix(toks)
            if banned:
                return False, why
            pat = " ".join(norm_argv0(t) if i == 0 else t for i, t in enumerate(toks))
        elif kind == "regex":
            try:
                re.compile(pat)
            except re.error as exc:
                return False, f"正则表达式无效: {exc}"

        with self._lock:
            for r in self.whitelist_rules:
                if r["kind"] == kind and r["pattern"].lower() == pat.lower():
                    r["enabled"] = True
                    if persist:
                        self.save_to_config()
                    self._notify_change()
                    return True, "已存在相同白名单规则，已确保启用"
            self.whitelist_rules.append(
                {
                    "id": f"wl-{uuid.uuid4().hex[:8]}",
                    "kind": kind,
                    "pattern": pat,
                    "enabled": True,
                    "note": note,
                }
            )
            if persist:
                self.save_to_config()
        self._notify_change()
        return True, f"已添加白名单规则: [{kind}] {pat}"

    def remove_whitelist_rule(self, rule_id: str, persist: bool = True) -> None:
        with self._lock:
            self.whitelist_rules = [r for r in self.whitelist_rules if r["id"] != rule_id]
            if persist:
                self.save_to_config()
        self._notify_change()

    def toggle_whitelist_rule(self, rule_id: str, enabled: Optional[bool] = None, persist: bool = True) -> None:
        with self._lock:
            for r in self.whitelist_rules:
                if r["id"] == rule_id:
                    r["enabled"] = (not r.get("enabled", True)) if enabled is None else bool(enabled)
                    break
            if persist:
                self.save_to_config()
        self._notify_change()

    def add_custom_redline(self, kind: str, pattern: str, name: str = "", persist: bool = True) -> Tuple[bool, str]:
        pat = pattern.strip()
        if not pat:
            return False, "红线匹配模式不能为空"
        kind = kind.lower()
        if kind not in ("prefix", "substring", "regex"):
            return False, f"不支持的红线类型: {kind}"
        if kind == "regex":
            try:
                re.compile(pat)
            except re.error as exc:
                return False, f"正则表达式无效: {exc}"
        with self._lock:
            self.redline_rules.append(
                {
                    "id": f"rl-{uuid.uuid4().hex[:8]}",
                    "name": name.strip() or f"自定义红线 ({pat})",
                    "kind": kind,
                    "pattern": pat,
                    "enabled": True,
                    "builtin": False,
                }
            )
            if persist:
                self.save_to_config()
        self._notify_change()
        return True, f"已添加命令红线: {pat}"

    def remove_custom_redline(self, rule_id: str, persist: bool = True) -> Tuple[bool, str]:
        with self._lock:
            for r in self.redline_rules:
                if r["id"] == rule_id and r.get("builtin"):
                    return False, "内置红线不可删除，可切换启用/禁用状态"
            self.redline_rules = [r for r in self.redline_rules if r["id"] != rule_id]
            if persist:
                self.save_to_config()
        self._notify_change()
        return True, "已删除自定义红线"

    def toggle_redline(self, rule_id: str, enabled: Optional[bool] = None, persist: bool = True) -> None:
        with self._lock:
            for r in self.redline_rules:
                if r["id"] == rule_id:
                    r["enabled"] = (not r.get("enabled", True)) if enabled is None else bool(enabled)
                    break
            if persist:
                self.save_to_config()
        self._notify_change()

    def clear_session_grants(self) -> None:
        with self._lock:
            self.session_grants.clear()
        self._notify_change()

    # ---- Static Matching (Redlines & Whitelist) ----

    def check_redline(self, command: str, analysis: Optional[CommandAnalysis] = None) -> Optional[Tuple[str, str]]:
        """Return `(rule_id, reason)` if `command` violates any enabled Redline, else None."""
        an = analysis or analyze_command(command)
        if an.wrapper_depth_exceeded:
            return ("builtin-wrapper-depth", "命令包装嵌套超过安全上限 (8 层)，触发红线硬拦截")

        with self._lock:
            rules = [dict(r) for r in self.redline_rules if r.get("enabled", True)]

        for seg in an.segments:
            head = seg.norm_head
            bare_args = seg.bare_args
            # Bare unquoted segment text for custom prefix/substring/regex matching
            bare_seg, _ = blank_quoted_literals(seg.unescaped)
            bare_seg_norm = " ".join(bare_seg.strip().split())

            for rule in rules:
                kind = rule.get("kind")
                if kind == "argv":
                    if head == rule["argv0"] and re.search(rule["args_regex"], bare_args, re.IGNORECASE):
                        return (rule["id"], f"命中命令红线 [{rule['name']}]")
                elif kind == "argv_prefix":
                    if head.startswith(rule["argv0"]) and re.search(rule["args_regex"], bare_args, re.IGNORECASE):
                        return (rule["id"], f"命中命令红线 [{rule['name']}]")
                elif kind == "argv_in":
                    if head in rule["argv0_list"] and re.search(rule["args_regex"], bare_args, re.IGNORECASE):
                        return (rule["id"], f"命中命令红线 [{rule['name']}]")
                elif kind == "prefix":
                    pat_toks = [t[0] for t in tokenize_top_level(rule["pattern"])]
                    if pat_toks and len(seg.argv) >= len(pat_toks):
                        if head == norm_argv0(pat_toks[0]) and all(
                            seg.argv[idx].lower() == pat_toks[idx].lower() for idx in range(1, len(pat_toks))
                        ):
                            return (rule["id"], f"命中自定义红线 [{rule['name']}]")
                elif kind == "substring":
                    pat_low = rule["pattern"].lower()
                    if pat_low in bare_seg_norm.lower() or pat_low in seg.unescaped.lower():
                        return (rule["id"], f"命中自定义红线 [{rule['name']}]")
                elif kind == "regex":
                    if re.search(rule["pattern"], bare_seg_norm, re.IGNORECASE) or re.search(
                        rule["pattern"], seg.unescaped, re.IGNORECASE
                    ):
                        return (rule["id"], f"命中自定义红线 [{rule['name']}]")
        return None

    @staticmethod
    def _segment_matches_prefix(seg: SegmentInfo, pattern: str) -> bool:
        pat_toks = [t[0] for t in tokenize_top_level(pattern)]
        if not pat_toks or len(seg.argv) < len(pat_toks):
            return False
        if seg.norm_head != norm_argv0(pat_toks[0]):
            return False
        for i in range(1, len(pat_toks)):
            if seg.argv[i].lower() != pat_toks[i].lower():
                return False
        return True

    def check_whitelist(self, command: str, analysis: Optional[CommandAnalysis] = None) -> Optional[Tuple[str, str]]:
        """Return `(rule_id, summary)` if `command` is covered by enabled whitelist rules."""
        an = analysis or analyze_command(command)
        cleaned = command.strip()
        if not an.segments:
            return None

        with self._lock:
            rules = [dict(r) for r in self.whitelist_rules if r.get("enabled", True)]

        # 1. Exact full-command rules can match compound/script commands safely
        for r in rules:
            if r["kind"] == "exact" and cleaned.lower() == r["pattern"].strip().lower():
                return (r["id"], f"命中精确白名单: {r['pattern']}")
            if r["kind"] == "regex" and not an.has_shell_meta:
                if re.fullmatch(r["pattern"], cleaned, re.IGNORECASE):
                    return (r["id"], f"命中正则白名单: {r['pattern']}")

        if cleaned.lower().startswith("mcp:"):
            head_tok = cleaned.split(None, 1)[0].lower()
            for r in rules:
                if r["kind"] == "prefix" and head_tok.startswith(r["pattern"].strip().lower()):
                    return (r["id"], f"命中 MCP 工具白名单: {r['pattern']}")
            return None

        # 2. Prefix rules ONLY apply when there are NO shell redirections/substitutions/evals
        if an.has_shell_meta or an.has_script_eval:
            return None

        prefix_rules = [r for r in rules if r["kind"] == "prefix"]
        if not prefix_rules:
            return None

        matched_ids: List[str] = []
        for seg in an.segments:
            hit = None
            for r in prefix_rules:
                if self._segment_matches_prefix(seg, r["pattern"]):
                    hit = r
                    break
            if hit is None:
                return None
            matched_ids.append(hit["id"])
        return (matched_ids[0], f"全部分段命中前缀白名单 ({len(an.segments)} 段)")

    def check_session_grant(self, command: str, analysis: Optional[CommandAnalysis] = None) -> Optional[str]:
        an = analysis or analyze_command(command)
        cleaned = command.strip()
        with self._lock:
            grants = list(self.session_grants.values())
        for g in grants:
            if g["kind"] == "exact" and g["pattern"].lower() == cleaned.lower():
                return g["label"]
        if cleaned.lower().startswith("mcp:"):
            head_tok = cleaned.split(None, 1)[0].lower()
            for g in grants:
                if g["kind"] == "prefix" and head_tok.startswith(g["pattern"].strip().lower()):
                    return g["label"]
            return None
        if not an.has_shell_meta and not an.has_script_eval and an.segments:
            prefix_grants = [g for g in grants if g["kind"] == "prefix"]
            if prefix_grants and all(
                any(self._segment_matches_prefix(seg, g["pattern"]) for g in prefix_grants)
                for seg in an.segments
            ):
                return "本会话前缀授权"
        return None

    def evaluate_static(self, command: str) -> ApprovalVerdict:
        """Dry-run static evaluation (Redline -> Policy -> Whitelist -> Session) for UI sandbox testing."""
        an = analyze_command(command)
        red = self.check_redline(command, an)
        if red is not None:
            return ApprovalVerdict(False, "redline", red[1], rule_id=red[0], risk_level="high")

        risk_lv = "high" if an.high_risk_warning else ("medium" if an.has_shell_meta else "low")
        if self.policy == "deny_all":
            return ApprovalVerdict(False, "policy_deny", "当前策略为全部拒绝 (deny_all)", risk_level=risk_lv)

        wl = self.check_whitelist(command, an)
        if wl is not None:
            return ApprovalVerdict(True, "whitelist", wl[1], rule_id=wl[0], risk_level=risk_lv)

        sg = self.check_session_grant(command, an)
        if sg is not None:
            return ApprovalVerdict(True, "session", f"命中本会话临时放行 ({sg})", risk_level=risk_lv)

        if self.policy == "allow_all":
            return ApprovalVerdict(True, "policy_allow", "当前策略为全部放行 (allow_all，且未触碰红线)", risk_level=risk_lv)

        if self.policy == "allowlist":
            return ApprovalVerdict(False, "policy_deny", "当前策略为仅白名单放行 (allowlist)，该命令未命中白名单", risk_level=risk_lv)

        return ApprovalVerdict(False, "pending_review", "需进入「代我审核」或人工图形化审批", risk_level=risk_lv)

    # ---- Full Runtime Approval Flow ----

    def _record_audit(
        self,
        source: str,
        workspace: Path,
        command: str,
        verdict: ApprovalVerdict,
        tool: str = "run_command",
        cwd: str = "",
    ) -> None:
        sess_id, _ = workspace_resolver.extract_session_info(workspace)
        disp_ws = self.ws_resolver.format_display_workspace(workspace)
        entry = {
            "time": time.strftime("%H:%M:%S"),
            "source": source,
            "session_id": sess_id,
            "workspace": disp_ws,
            "command": redact_secrets(command)[:240],
            "approved": verdict.approved,
            "stage": verdict.stage,
            "risk": verdict.risk_level,
            "reason": verdict.reason,
        }
        with self._lock:
            self._audit_log.insert(0, entry)
            if len(self._audit_log) > 100:
                self._audit_log = self._audit_log[:100]
            al = self.audit_logger
        if al is not None and tool == "run_command":
            try:
                al.log_command(
                    session_id=sess_id,
                    workspace=disp_ws,
                    source=source,
                    command=redact_secrets(command),
                    approved=verdict.approved,
                    stage=verdict.stage,
                    risk_level=verdict.risk_level,
                    reason=verdict.reason,
                    rule_id=verdict.rule_id,
                    cwd=cwd,
                    tool=tool,
                )
            except Exception:
                pass
        self._notify_change()

    def get_audit_log(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(x) for x in self._audit_log]

    def get_pending_tickets(self) -> List[PendingApprovalTicket]:
        with self._lock:
            return list(self._pending_tickets.values())

    def resolve_ticket(self, ticket_id: str, approved: bool, scope: str = "once") -> bool:
        """Called by GUI when user clicks Allow Once / Session / Whitelist / Deny."""
        with self._lock:
            ticket = self._pending_tickets.pop(ticket_id, None)
            if ticket is None:
                return False
            ticket.decision = {"approved": bool(approved), "scope": scope}

            if approved:
                if scope == "session":
                    if ticket.proposal.get("can_persist_prefix") and ticket.proposal.get("prefix"):
                        p = ticket.proposal["prefix"]
                        key = f"prefix:{p.lower()}"
                        self.session_grants[key] = {"kind": "prefix", "pattern": p, "label": f"前缀 [{p}]"}
                    else:
                        ex = ticket.command.strip()
                        key = f"exact:{ex.lower()}"
                        self.session_grants[key] = {"kind": "exact", "pattern": ex, "label": f"精确 [{redact_secrets(ex)[:40]}]"}
                elif scope == "always_prefix" and ticket.proposal.get("can_persist_prefix"):
                    self.add_whitelist_rule("prefix", ticket.proposal["prefix"], note="审批弹窗记住前缀")
                elif scope == "always_exact" and ticket.proposal.get("can_persist_exact"):
                    self.add_whitelist_rule("exact", ticket.command.strip(), note="审批弹窗记住精确命令")

            ticket.event.set()
        self._notify_change()
        return True

    def approve_with_detail(
        self,
        workspace: Path,
        tool: str,
        command: str,
        params: Optional[Dict[str, Any]] = None,
        source: str = "mcp",
    ) -> ApprovalVerdict:
        if tool not in ("run_command", "mcp_call"):
            return ApprovalVerdict(True, "whitelist", "非命令工具免审", risk_level="low")

        an = analyze_command(command)
        eff_cwd = str((params or {}).get("cwd") or self.ws_resolver.default_exec_cwd(workspace))
        static_v = self.evaluate_static(command)
        if static_v.stage != "pending_review":
            self._record_audit(source, workspace, command, static_v, tool=tool, cwd=eff_cwd)
            return static_v

        escalation_note = ""
        risk_lv = static_v.risk_level

        sess_id, _ = workspace_resolver.extract_session_info(workspace)
        cfg_folders = self.ws_resolver.get_configured_folders(workspace)
        disp_ws = " ; ".join(cfg_folders) if cfg_folders else ""
        ai_ws_context = disp_ws if disp_ws else f"(会话 {sess_id} 未配置选定工作区)"

        # Step 4: AI Auto-Review ("代我审核") when enabled
        reviewer = self.auto_reviewer
        if reviewer is not None and reviewer.is_enabled():
            rev_decision = reviewer.review_command(
                command=redact_secrets(command),
                workspace=ai_ws_context,
                cwd=eff_cwd,
                source=source,
                high_risk=an.high_risk_warning,
                risk_reasons=an.high_risk_reasons,
            )
            risk_lv = rev_decision.get("risk", risk_lv)
            verdict_str = rev_decision.get("verdict", "escalate")
            reason_str = rev_decision.get("reason", "")
            model_str = rev_decision.get("model", "ai")
            if verdict_str == "approve":
                v = ApprovalVerdict(
                    True,
                    "auto_review",
                    f"代我审核放行 ({model_str}): {reason_str}",
                    risk_level=risk_lv,
                )
                self._emit_log(f"[guard] AI auto-approved ({model_str}) [{sess_id}]: {redact_secrets(command)[:80]}")
                self._record_audit(source, workspace, command, v, tool=tool, cwd=eff_cwd)
                return v
            if verdict_str == "deny":
                v = ApprovalVerdict(
                    False,
                    "auto_review",
                    f"代我审核拦截 ({model_str}): {reason_str}",
                    risk_level=risk_lv,
                )
                self._emit_log(f"[guard] AI auto-denied ({model_str}) [{sess_id}]: {redact_secrets(command)[:80]} -> {reason_str}")
                self._record_audit(source, workspace, command, v, tool=tool, cwd=eff_cwd)
                return v
            escalation_note = f"🤖 代我审核转交人工 ({model_str}): {reason_str}"
            self._emit_log(f"[guard] AI auto-review escalated ({model_str}) [{sess_id}]: {reason_str}")

        # Step 5: Graphical Approval Popup (if GUI presenter registered)
        with self._lock:
            presenter = self._gui_presenter
            timeout_s = self.approval_timeout_s

        if presenter is not None:
            now = time.time()
            proposal = propose_safe_whitelist_rule(command, an)
            ticket = PendingApprovalTicket(
                ticket_id=f"ap-{uuid.uuid4().hex[:10]}",
                source=source,
                session_id=sess_id,
                workspace=str(workspace),
                display_workspace=disp_ws,
                tool=tool,
                command=command,
                redacted_command=redact_secrets(command),
                cwd=eff_cwd,
                created_at=now,
                expires_at=now + timeout_s,
                high_risk=an.high_risk_warning,
                risk_reasons=list(an.high_risk_reasons),
                escalation_note=escalation_note,
                proposal=proposal,
            )
            with self._lock:
                if len(self._pending_tickets) >= 32:
                    v = ApprovalVerdict(False, "human", "待审队列已满 (>32)，触发背压拒绝", risk_level=risk_lv)
                    self._record_audit(source, workspace, command, v, tool=tool, cwd=eff_cwd)
                    return v
                self._pending_tickets[ticket.ticket_id] = ticket
            self._notify_change()
            try:
                presenter(ticket)
            except Exception:
                pass

            signaled = ticket.event.wait(timeout=timeout_s)
            if not signaled or ticket.decision is None:
                with self._lock:
                    self._pending_tickets.pop(ticket.ticket_id, None)
                self._notify_change()
                timeout_reason = f"图形化审批超时 ({int(timeout_s)}s)，已自动拒绝"
                if escalation_note:
                    timeout_reason = f"{timeout_reason} | {escalation_note}"
                v = ApprovalVerdict(False, "human", timeout_reason, risk_level=risk_lv)
                self._record_audit(source, workspace, command, v, tool=tool, cwd=eff_cwd)
                return v

            approved = bool(ticket.decision.get("approved"))
            scope = ticket.decision.get("scope", "once")
            human_reason = f"人工审批{'通过' if approved else '拒绝'} (粒度: {scope})"
            if escalation_note:
                human_reason = f"{human_reason} | {escalation_note}"
            v = ApprovalVerdict(
                approved,
                "human",
                human_reason,
                risk_level=risk_lv,
            )
            self._record_audit(source, workspace, command, v, tool=tool, cwd=eff_cwd)
            return v

        # Step 6: Console fallback when running headless CLI without GUI
        if not self.interactive_cli_fallback:
            v = ApprovalVerdict(
                False,
                "human",
                escalation_note or "需要人工审批，但当前运行在无界面非交互模式",
                risk_level=risk_lv,
            )
            self._record_audit(source, workspace, command, v, tool=tool, cwd=eff_cwd)
            return v

        print("\n[guard] 需要人工审批命令")
        print(f"[guard] 来源通道: {source} | 工作区: {workspace}")
        if an.high_risk_warning:
            print(f"[guard] ⚠️ 高危提示: {'; '.join(an.high_risk_reasons)}")
        if escalation_note:
            print(f"[guard] {escalation_note}")
        print(f"[guard] 命令内容: {redact_secrets(command)}")
        try:
            answer = input("是否批准执行? [y=仅本次 / s=本会话允许 / a=加入白名单 / N=拒绝] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = "n"

        if answer in ("y", "yes"):
            v = ApprovalVerdict(True, "human", "控制台人工批准 (仅本次)", risk_level=risk_lv)
        elif answer == "s":
            prop = propose_safe_whitelist_rule(command, an)
            with self._lock:
                if prop.get("can_persist_prefix") and prop.get("prefix"):
                    p = prop["prefix"]
                    self.session_grants[f"prefix:{p.lower()}"] = {"kind": "prefix", "pattern": p, "label": f"前缀 [{p}]"}
                else:
                    ex = command.strip()
                    self.session_grants[f"exact:{ex.lower()}"] = {"kind": "exact", "pattern": ex, "label": "精确命令"}
            v = ApprovalVerdict(True, "human", "控制台人工批准 (本会话允许)", risk_level=risk_lv)
        elif answer == "a":
            prop = propose_safe_whitelist_rule(command, an)
            if prop.get("can_persist_prefix") and prop.get("prefix"):
                self.add_whitelist_rule("prefix", prop["prefix"], note="控制台审批记住前缀")
            elif prop.get("can_persist_exact"):
                self.add_whitelist_rule("exact", command.strip(), note="控制台审批记住精确命令")
            v = ApprovalVerdict(True, "human", "控制台人工批准并写入白名单", risk_level=risk_lv)
        else:
            v = ApprovalVerdict(False, "human", "控制台人工拒绝", risk_level=risk_lv)
        self._record_audit(source, workspace, command, v, tool=tool, cwd=eff_cwd)
        return v

    def approve(self, workspace: Path, tool: str, command: str, params: Optional[Dict[str, Any]] = None) -> bool:
        """Drop-in compatible interface with legacy `bridge.Approver.approve`."""
        return self.approve_with_detail(workspace, tool, command, params=params, source="mcp").approved
