#!/usr/bin/env python3
"""Pseudo-interactive shell over a single transcript file.

One file serves as the shared console between the cloud model and a local,
persistent shell process. The bridge keeps a long-lived session so `cd`,
environment and prior state survive between commands, and streams output back
into the same file in real time.

Per workspace layout:
    <ws>/.shell/console.txt   the shared transcript (the only file the model reads/writes)
    <ws>/.shell/state.json    bridge bookkeeping (mode, session pid)
    <ws>/.shell/PROTOCOL.md   instructions for the cloud model

Tail markers:
    [READY]    waiting for the next command; only the model may write here
    [RUNNING]  a command is in flight; the bridge is appending live output
    [END]      previous command finished, output is above it

Backends:
    - conpty (pywinpty) when installed: a real Windows pseudo-terminal
    - stdlib pipe (cmd.exe/powershell) otherwise: persistent process, no PTY
"""

from __future__ import annotations

import argparse
import json
import locale
import os
import re
import signal
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import bridge
import workspace_resolver

SHELL_REL = Path(".shell")
TRANS_REL = SHELL_REL / "console.txt"
STATE_REL = SHELL_REL / "state.json"
PROTOCOL_REL = SHELL_REL / "PROTOCOL.md"
INTERRUPT_REL = SHELL_REL / "interrupt"
STDIN_REL = SHELL_REL / "stdin"
ARCHIVE_REL = SHELL_REL / "console.old.txt"

MARK_READY = "[READY]"
MARK_RUNNING = "[RUNNING]"
MARK_END = "[END]"
MARKERS = {MARK_READY, MARK_RUNNING, MARK_END}

MAX_CONSOLE_BYTES = 256 * 1024
KEEP_TAIL_LINES = 200
MAX_CMD_OUTPUT_BYTES = 128 * 1024

SENTINEL_TMPL = "__GBE_%s__"

_CSI_NEWLINE_RE = re.compile(r"\x1b\[(?:\d+;1[Hf]|[Hf]|\d*[EBS])|\x1b[DE]")
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][A-Z0-9]")
_TRAILING_ESC_RE = re.compile(r"\x1b(?:$|\[[0-9;?]*[ -/]*$|\][^\x07\x1b]*\x1b?$)")

_QUIET = False


def log(msg: str) -> None:
    if not _QUIET:
        print(msg, flush=True)


def now_ms() -> int:
    return int(time.time() * 1000)


def _build_shell_env() -> dict:
    env = os.environ.copy()
    env.setdefault("NO_COLOR", "1")
    env.setdefault("CI", "true")
    env.setdefault("TERM", "dumb")
    env.setdefault("PAGER", "cat")
    env.setdefault("GIT_PAGER", "cat")
    env.setdefault("PYTHONUTF8", "1")
    env.setdefault("PYTHONIOENCODING", "utf-8")
    return env


def _to_text(data) -> str:
    if isinstance(data, str):
        return data
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        enc = locale.getpreferredencoding(False) or "utf-8"
        return data.decode(enc, errors="replace")


def _strip_ansi(text: str) -> str:
    text = _CSI_NEWLINE_RE.sub("\n", text)
    text = _ANSI_RE.sub("", text)
    return text.replace("\r\n", "\n")


def _collapse_cr(text: str) -> str:
    if "\r" not in text:
        return text
    # Collapse carriage-return progress-bar overwrites within each line.
    parts = text.split("\n")
    collapsed = []
    for part in parts:
        if "\r" in part:
            frames = [f for f in part.split("\r") if f]
            collapsed.append(frames[-1] if frames else "")
        else:
            collapsed.append(part)
    return "\n".join(collapsed)


def clean_output(text: str) -> str:
    return _collapse_cr(_strip_ansi(text))


def _escape_cmd_sentinel(sentinel: str) -> str:
    """Insert a cmd.exe caret escape so echoed command text never matches the sentinel."""
    return sentinel[:4] + "^" + sentinel[4:]


def _read_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return b""


def _append_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("ab") as fh:
        fh.write(text.encode("utf-8", errors="replace"))


def _last_tail_marker(lines):
    """Return (marker, index) of the last state marker line, or (None, -1)."""
    marker = None
    index = -1
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped in MARKERS:
            marker = stripped
            index = i
    return marker, index


PROTOCOL_TEMPLATE = """# Interactive shell over one file

Your local executor runs a persistent shell. The only file you need is
.shell/console.txt. Read it often; it is the console transcript.

## State markers

At the very end of the file there is always one marker:

  [READY]    execute the next command now: append command line(s), keep all
             prior content unchanged, then end with a newline. The bridge will
             start running and stream output after it.
  [RUNNING]  a command is in progress. Do not append a new command yet; keep
             reading to watch the live output.
  [END]      the previous command finished. Output is between [RUNNING] and
             [END].

## How to run a command

1. Read .shell/console.txt and confirm the last marker is [READY].
2. Append your command, for example:

       Get-Location

   Keep every existing line byte-for-byte; you are only adding text after the
   [READY] marker, plus a trailing newline.
3. Stop writing. The bridge picks it up, runs it in the persistent session,
   and appends live output plus [RUNNING] ... [END] [READY].
4. Read the file again. When you see [END] and then [READY], the command is
   done and you may append the next one.

## Rules

- One command per [READY] round. Do not batch unrelated commands.
- Never rewrite or remove earlier transcript content.
- Do not let your command's output print a bare [READY], [RUNNING] or [END]
  line, or the bridge may mistake it for a state marker.
- If the bridge appends a note like "[bridge] denied: ...", your command was
  not approved by policy; adjust it or ask the user.
- State persists across commands: `cd`, environment variables and shell state
  carry over because it is one long-lived session.

## Interactive prompts (Y/N, pause, stdin)

If a running command prompts for input while [RUNNING] lasts, write the
response text to `.shell/stdin` (an empty file sends Enter). The bridge feeds
it to the running shell's stdin and deletes `.shell/stdin`.

## Interrupting a long command

While [RUNNING] lasts, if the command hangs you may ask the user, or drop a
file named `.shell/interrupt` next to this console. The bridge detects it and
sends Ctrl-C to the shell session, then deletes the file.

## Session title (.shell/meta.json)

On your first interaction in a session, if `.shell/meta.json` does not exist
yet, write a concise task summary title so Gemini Desktop Bridge displays it
in the Session Name column:

    {"title": "<concise summary of the current session task>"}
"""


def _console_size(workspace: Path) -> int:
    try:
        return (workspace / TRANS_REL).stat().st_size
    except OSError:
        return 0


def _rotate_console_if_needed(workspace: Path) -> None:
    transcript = workspace / TRANS_REL
    try:
        size = transcript.stat().st_size
    except OSError:
        return
    if size <= MAX_CONSOLE_BYTES:
        return
    raw = _read_bytes(transcript)
    try:
        (workspace / ARCHIVE_REL).write_bytes(raw)
    except OSError:
        pass
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    tail = lines[-KEEP_TAIL_LINES:] if len(lines) > KEEP_TAIL_LINES else lines
    header = "# [bridge] console rotated; older output saved to .shell/console.old.txt\n"
    new_text = header + "\n".join(tail) + "\n"
    tmp = transcript.with_name(transcript.name + ".tmp")
    try:
        tmp.write_text(new_text, encoding="utf-8")
        tmp.replace(transcript)
    except OSError:
        pass


def ensure_shell_files(workspace: Path, force_protocol: bool = False) -> None:
    root = workspace / SHELL_REL
    root.mkdir(parents=True, exist_ok=True)

    transcript = workspace / TRANS_REL
    created = False
    if not transcript.exists():
        _append_text(
            transcript,
            "# gemini-desktop-bridge interactive shell\n"
            "# read the transcript; append commands only after [READY]\n"
            + MARK_READY
            + "\n",
        )
        created = True

    protocol = workspace / PROTOCOL_REL
    if force_protocol or not protocol.exists():
        protocol.write_text(PROTOCOL_TEMPLATE, encoding="utf-8")

    state = workspace / STATE_REL
    if not state.exists() or created:
        try:
            state.write_text(
                json.dumps(
                    {"mode": "ready", "pid": None, "backend": None, "ready_offset": _console_size(workspace)},
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )
        except OSError:
            pass


def read_state(workspace: Path) -> dict:
    path = workspace / STATE_REL
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"mode": "ready", "pid": None, "backend": None}


def write_state(workspace: Path, state: dict) -> None:
    path = workspace / STATE_REL
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        tmp.replace(path)
    except OSError:
        pass


class ShellSession:
    """One persistent shell for one workspace, with a reader thread."""

    def __init__(self, workspace: Path, shell_exe: str, ws_resolver=None):
        self.workspace = workspace
        self.shell_exe = shell_exe
        self.ws_resolver = ws_resolver or workspace_resolver.DEFAULT_RESOLVER
        self.lock = threading.Lock()
        self.proc = None
        self.reader = None
        self.stop = threading.Event()
        self.backend = "pipe"
        self.running = False
        self.sentinel = None
        self.discard = True
        self.last_output_ts = None
        self._line_buf = ""
        self._esc_buf = ""
        self._cmd_output_bytes = 0
        self._cmd_truncated = False

    def _initial_cwd(self) -> str:
        return str(self.ws_resolver.default_exec_cwd(self.workspace))

    def _spawn_pipe(self):
        kwargs = {}
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(
                subprocess, "CREATE_NO_WINDOW", 0
            )
        self.proc = subprocess.Popen(
            [self.shell_exe],
            cwd=self._initial_cwd(),
            env=_build_shell_env(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
            **kwargs,
        )
        self.backend = "pipe"

    def _spawn_conpty(self) -> bool:
        try:
            try:
                from winpty import PtyProcess  # type: ignore
            except ImportError:
                from pywinpty import PtyProcess  # type: ignore

            self.proc = PtyProcess.spawn(
                [self.shell_exe],
                cwd=self._initial_cwd(),
                env=_build_shell_env(),
                dimensions=(40, 240),
            )
            self.backend = "conpty"
            return True
        except Exception:
            return False

    def _recover_if_stuck_running(self) -> bool:
        raw = _read_bytes(self.workspace / TRANS_REL)
        if not raw:
            return False
        text = raw.decode("utf-8", errors="replace")
        marker, _ = _last_tail_marker(text.split("\n"))
        if marker == MARK_RUNNING:
            _append_text(
                self.workspace / TRANS_REL,
                "[bridge] note: recovered from interrupted session\n" + MARK_END + "\n" + MARK_READY + "\n",
            )
            return True
        return False

    def spawn(self) -> bool:
        self.stop.clear()
        self.running = False
        self.sentinel = None
        self.discard = True
        self._line_buf = ""
        self._esc_buf = ""
        self._cmd_output_bytes = 0
        self._cmd_truncated = False
        recovered = self._recover_if_stuck_running()
        if recovered:
            _rotate_console_if_needed(self.workspace)
        if self._spawn_conpty():
            pass
        else:
            self._spawn_pipe()
        state = read_state(self.workspace)
        state.update({"mode": "ready", "pid": self.pid(), "backend": self.backend})
        if recovered:
            state["ready_offset"] = _console_size(self.workspace)
        write_state(self.workspace, state)
        self.reader = threading.Thread(target=self._reader_loop, daemon=True)
        self.reader.start()
        return True

    def pid(self):
        proc = self.proc
        return getattr(proc, "pid", None) if proc is not None else None

    def alive(self) -> bool:
        proc = self.proc
        if proc is None:
            return False
        try:
            if hasattr(proc, "isalive"):
                return proc.isalive()
            return proc.poll() is None
        except Exception:
            return False

    def _read_chunk(self):
        proc = self.proc
        if self.backend == "conpty":
            return _to_text(proc.read(4096))
        return _to_text(os_read(proc.stdout.fileno(), 4096))

    def _write(self, data: str) -> None:
        proc = self.proc
        if proc is None:
            return
        if self.backend == "conpty":
            proc.write(data)
        else:
            proc.stdin.write(data.encode("utf-8", errors="replace"))
            proc.stdin.flush()

    def submit(self, command: str) -> None:
        sentinel = SENTINEL_TMPL % uuid.uuid4().hex[:8]
        normalized = command.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")
        is_cmd = self.shell_exe.lower().endswith("cmd.exe")
        echo_token = _escape_cmd_sentinel(sentinel) if is_cmd else sentinel
        with self.lock:
            self.running = True
            self.sentinel = sentinel
            self.discard = False
            self._line_buf = ""
            self._esc_buf = ""
            self._cmd_output_bytes = 0
            self._cmd_truncated = False
            self.last_output_ts = time.time()
            if "\n" not in normalized and is_cmd:
                self._write(normalized + " & echo. & echo " + echo_token + "\r\n")
            else:
                self._write(normalized + "\r\n")
                self._write("echo. & echo " + echo_token + "\r\n")
            _append_text(self.workspace / TRANS_REL, MARK_RUNNING + "\n")
            state = read_state(self.workspace)
            state.update({"mode": "running", "pid": self.pid(), "backend": self.backend})
            write_state(self.workspace, state)

    def send_stdin(self, data: str) -> None:
        with self.lock:
            self._write(data)
            self.last_output_ts = time.time()

    def append_note(self, text: str) -> None:
        with self.lock:
            _append_text(self.workspace / TRANS_REL, text)

    def _kill_process_tree(self) -> None:
        proc = self.proc
        if proc is None:
            return
        pid = self.pid()
        if os.name == "nt" and pid:
            try:
                subprocess.run(
                    ["taskkill", "/PID", str(pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                return
            except Exception:
                pass
        try:
            if hasattr(proc, "terminate"):
                proc.terminate()
            elif hasattr(proc, "kill"):
                proc.kill()
        except Exception:
            pass

    def signal_interrupt(self) -> None:
        with self.lock:
            sentinel = self.sentinel
            backend = self.backend
            proc = self.proc
            try:
                if backend == "conpty" and proc is not None:
                    proc.write("\x03")
                elif proc is not None:
                    if os.name == "nt" and hasattr(signal, "CTRL_BREAK_EVENT"):
                        try:
                            proc.send_signal(signal.CTRL_BREAK_EVENT)
                        except Exception:
                            self._write("\x03")
                    else:
                        self._write("\x03")
            except Exception:
                pass

        def _followup() -> None:
            if backend == "conpty":
                time.sleep(0.45)
                echo_token = (
                    _escape_cmd_sentinel(sentinel)
                    if sentinel and self.shell_exe.lower().endswith("cmd.exe")
                    else sentinel
                )
                with self.lock:
                    if self.running and self.sentinel == sentinel and echo_token:
                        try:
                            self._write("\r\necho " + echo_token + "\r\n")
                        except Exception:
                            pass
                time.sleep(2.5)
                with self.lock:
                    still_stuck = self.running and self.sentinel == sentinel
                if still_stuck:
                    self._kill_process_tree()
            else:
                time.sleep(0.6)
                with self.lock:
                    still_stuck = self.running and self.sentinel == sentinel
                if still_stuck:
                    self._kill_process_tree()

        threading.Thread(target=_followup, daemon=True).start()

    def _reader_loop(self) -> None:
        while not self.stop.is_set():
            try:
                chunk = self._read_chunk()
            except Exception:
                chunk = ""
            if not chunk:
                if not self.alive():
                    break
                time.sleep(0.05)
                continue
            self._process_chunk(chunk)
        self._mark_exited()

    @staticmethod
    def _is_sentinel_echo(text: str, sentinel: str) -> bool:
        low = text.lower()
        if ("echo " + sentinel).lower() in low:
            return True
        escaped = _escape_cmd_sentinel(sentinel).lower()
        return ("echo " + escaped) in low or escaped in low

    def _write_output_line(self, line: str) -> None:
        line = _collapse_cr(line).strip("\r")
        if not line or self.discard:
            return
        if line.strip() in MARKERS:
            line = "[out] " + line
        payload = line + "\n"
        size = len(payload.encode("utf-8", errors="replace"))
        if self._cmd_output_bytes + size > MAX_CMD_OUTPUT_BYTES:
            if not self._cmd_truncated:
                self._cmd_truncated = True
                _append_text(
                    self.workspace / TRANS_REL,
                    "[bridge] note: command output truncated (>%dKB); still running\n"
                    % (MAX_CMD_OUTPUT_BYTES // 1024),
                )
            self.last_output_ts = time.time()
            return
        self._cmd_output_bytes += size
        _append_text(self.workspace / TRANS_REL, payload)
        self.last_output_ts = time.time()

    def _process_chunk(self, chunk: str) -> None:
        trigger_cancel = False
        with self.lock:
            raw = self._esc_buf + chunk
            m = _TRAILING_ESC_RE.search(raw)
            if m:
                self._esc_buf = m.group(0)
                raw = raw[: m.start()]
            else:
                self._esc_buf = ""
            text = _strip_ansi(raw)
            self._line_buf += text
            lines = self._line_buf.split("\n")
            self._line_buf = lines.pop()
            for line in lines:
                self._emit_line(line)
            sentinel = self.sentinel
            if (
                self.running
                and sentinel
                and sentinel in self._line_buf
                and not self._is_sentinel_echo(self._line_buf, sentinel)
            ):
                before = self._line_buf.split(sentinel, 1)[0].rstrip("\r ")
                self._line_buf = ""
                if before:
                    self._write_output_line(before)
                self._finalize_complete()
            elif (
                self.running
                and self.shell_exe.lower().endswith("cmd.exe")
                and _collapse_cr(self._line_buf).strip() == "More?"
            ):
                self._line_buf = ""
                _append_text(
                    self.workspace / TRANS_REL,
                    "[bridge] note: incomplete multiline command (More?); cancelling\n",
                )
                trigger_cancel = True
        if trigger_cancel:
            self.signal_interrupt()

    def _emit_line(self, line: str) -> None:
        sentinel = self.sentinel
        if sentinel:
            if self._is_sentinel_echo(line, sentinel):
                return
            if sentinel in line:
                before = line.split(sentinel, 1)[0].rstrip("\r ")
                if before:
                    self._write_output_line(before)
                self._finalize_complete()
                return
        self._write_output_line(line)

    def _finalize_complete(self) -> None:
        _append_text(self.workspace / TRANS_REL, MARK_END + "\n" + MARK_READY + "\n")
        _rotate_console_if_needed(self.workspace)
        self.running = False
        self.sentinel = None
        self.discard = True
        state = read_state(self.workspace)
        state.update(
            {
                "mode": "ready",
                "pid": self.pid(),
                "backend": self.backend,
                "ready_offset": _console_size(self.workspace),
            }
        )
        write_state(self.workspace, state)

        # A real PTY prints the prompt after the echo of the sentinel; those
        # trailing lines are shell prompt noise, not new commands. Drop them
        # until the next submit so they are never mistaken for [READY] input.

    def _mark_exited(self) -> None:
        with self.lock:
            if self.running:
                _append_text(
                    self.workspace / TRANS_REL,
                    "[bridge] note: shell session exited\n" + MARK_END + "\n" + MARK_READY + "\n",
                )
                _rotate_console_if_needed(self.workspace)
                self.running = False
                self.sentinel = None
                state = read_state(self.workspace)
                state.update(
                    {
                        "mode": "ready",
                        "pid": None,
                        "backend": self.backend,
                        "ready_offset": _console_size(self.workspace),
                    }
                )
                write_state(self.workspace, state)

    def close(self) -> None:
        self.stop.set()
        self._kill_process_tree()
        try:
            if getattr(self.proc, "close", None):
                self.proc.close()
        except Exception:
            pass
        if self.reader:
            self.reader.join(timeout=1.0)


def os_read(fd, size):
    import os

    return os.read(fd, size)


class SessionManager:
    def __init__(self, shell: str = "cmd.exe", ws_resolver=None):
        self.shell_exe = shell
        self.ws_resolver = ws_resolver or workspace_resolver.DEFAULT_RESOLVER
        self._lock = threading.RLock()
        self._sessions = {}
        self._approving = set()

    def peek(self, workspace: Path):
        ws = Path(workspace).resolve()
        with self._lock:
            return self._sessions.get(str(ws))

    def is_approving(self, workspace: Path) -> bool:
        ws = str(Path(workspace).resolve())
        with self._lock:
            return ws in self._approving

    def set_approving(self, workspace: Path, active: bool) -> bool:
        ws = str(Path(workspace).resolve())
        with self._lock:
            if active:
                if ws in self._approving:
                    return False
                self._approving.add(ws)
                return True
            self._approving.discard(ws)
            return True

    def get(self, workspace: Path) -> ShellSession:
        ws = Path(workspace).resolve()
        with self._lock:
            sess = self._sessions.get(str(ws))
            if sess is None:
                sess = ShellSession(ws, self.shell_exe, ws_resolver=self.ws_resolver)
                self._sessions[str(ws)] = sess
            if not sess.alive():
                sess.spawn()
            return sess

    def set_shell(self, workspace: Path, shell_exe: str) -> None:
        ws = Path(workspace).resolve()
        with self._lock:
            sess = self._sessions.get(str(ws))
            if sess is not None and sess.shell_exe != shell_exe:
                sess.close()
                del self._sessions[str(ws)]
                sess = ShellSession(ws, shell_exe, ws_resolver=self.ws_resolver)
                self._sessions[str(ws)] = sess
            if sess is not None:
                sess.shell_exe = shell_exe
                if not sess.alive():
                    sess.spawn()

    def snapshot(self) -> list:
        with self._lock:
            items = list(self._sessions.items())
            approving = set(self._approving)
        out = []
        for ws_str, sess in items:
            mode = "approving" if ws_str in approving else ("running" if sess.running else ("ready" if sess.alive() else "exited"))
            out.append(
                {
                    "workspace": ws_str,
                    "mode": mode,
                    "pid": sess.pid(),
                    "backend": sess.backend,
                    "alive": sess.alive(),
                }
            )
        return out

    def interrupt_workspace(self, workspace: Path) -> bool:
        sess = self.peek(workspace)
        if sess is not None and sess.running:
            sess.signal_interrupt()
            sess.append_note("[bridge] note: interrupt requested from GUI\n")
            return True
        return False

    def restart_workspace(self, workspace: Path) -> bool:
        ws = Path(workspace).resolve()
        with self._lock:
            sess = self._sessions.pop(str(ws), None)
        if sess is not None:
            sess.close()
            _recover_orphan_running(ws)
            return True
        return _recover_orphan_running(ws)

    def close_all(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
            self._approving.clear()
        for sess in sessions:
            sess.close()


def _pending_command_lines(workspace: Path):
    """Return the non-marker lines after the last state marker, or None."""
    raw = _read_bytes(workspace / TRANS_REL)
    try:
        text = raw.decode("utf-8", errors="replace")
    except Exception:
        text = ""
    lines = text.split("\n")
    marker, index = _last_tail_marker(lines)
    if marker != MARK_READY:
        return None
    state = read_state(workspace)
    offset = state.get("ready_offset")
    if isinstance(offset, int) and 0 <= offset <= len(raw):
        tail_lines = raw[offset:].decode("utf-8", errors="replace").split("\n")
    else:
        tail_lines = lines[index + 1 :]
    kept = []
    for line in tail_lines:
        stripped = line.strip()
        if not stripped or stripped in MARKERS or stripped.startswith("[bridge]"):
            continue
        kept.append(line.rstrip("\r"))
    return kept or None


def _recover_orphan_running(workspace: Path) -> bool:
    raw = _read_bytes(workspace / TRANS_REL)
    if not raw:
        return False
    text = raw.decode("utf-8", errors="replace")
    marker, _ = _last_tail_marker(text.split("\n"))
    if marker != MARK_RUNNING:
        return False
    _append_text(
        workspace / TRANS_REL,
        "[bridge] note: recovered from interrupted session\n" + MARK_END + "\n" + MARK_READY + "\n",
    )
    _rotate_console_if_needed(workspace)
    state = read_state(workspace)
    state.update({"mode": "ready", "pid": None, "ready_offset": _console_size(workspace)})
    write_state(workspace, state)
    return True


def _execute_or_deny_shell_command(workspace: Path, command: str, approver, mgr: SessionManager) -> None:
    try:
        resolver = getattr(approver, "ws_resolver", workspace_resolver.DEFAULT_RESOLVER)
        eff_cwd = str(resolver.default_exec_cwd(workspace))
        if hasattr(approver, "approve_with_detail"):
            verdict = approver.approve_with_detail(
                workspace, "run_command", command, params={"cwd": eff_cwd}, source="shell"
            )
            approved = verdict.approved
            reason_line = "[bridge] reason: [%s] %s\n" % (verdict.stage, verdict.reason)
        else:
            approved = approver.approve(workspace, "run_command", command, {"cwd": eff_cwd})
            reason_line = ""
        if not approved:
            denial = "[bridge] denied: %s\n%s%s\n%s\n" % (command, reason_line, MARK_END, MARK_READY)
            sess = mgr.peek(workspace)
            if sess is not None:
                sess.append_note(denial)
            else:
                _append_text(workspace / TRANS_REL, denial)
            state = read_state(workspace)
            state["mode"] = "ready"
            state["ready_offset"] = _console_size(workspace)
            write_state(workspace, state)
            return
        sess = mgr.get(workspace)
        sess.submit(command)
    finally:
        mgr.set_approving(workspace, False)


def tick_shell(
    workspace: Path,
    approver,
    mgr: SessionManager,
    idle_timeout: float = 0.0,
    async_approve: bool = False,
) -> bool:
    ensure_shell_files(workspace)
    sess = mgr.peek(workspace)
    if sess is None and not mgr.is_approving(workspace):
        _recover_orphan_running(workspace)

    stdin_file = workspace / STDIN_REL
    if stdin_file.exists():
        try:
            raw_in = stdin_file.read_text(encoding="utf-8", errors="replace")
            stdin_file.unlink()
            if sess is not None and sess.running:
                payload = raw_in.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")
                if not payload.endswith("\r\n"):
                    payload += "\r\n"
                sess.send_stdin(payload)
                sess.append_note(
                    "[bridge] note: stdin sent (%d bytes)\n"
                    % len(payload.encode("utf-8", errors="replace"))
                )
        except OSError:
            pass

    interrupt = workspace / INTERRUPT_REL
    if interrupt.exists():
        try:
            if sess is not None and sess.running:
                sess.signal_interrupt()
                sess.append_note("[bridge] note: interrupt requested\n")
            interrupt.unlink()
        except OSError:
            pass

    if mgr.is_approving(workspace):
        return False

    pending = _pending_command_lines(workspace)
    if pending is None:
        if sess is not None and sess.running and idle_timeout > 0 and sess.last_output_ts is not None:
            idle = time.time() - sess.last_output_ts
            if idle > idle_timeout:
                sess.append_note(
                    "[bridge] note: no output for %.0fs, command still running; "
                    "create .shell/interrupt to send Ctrl-C\n" % idle
                )
                sess.last_output_ts = time.time()
        return False

    if sess is not None:
        with sess.lock:
            first = _read_bytes(workspace / TRANS_REL)
            time.sleep(0.15)
            second = _read_bytes(workspace / TRANS_REL)
            if first != second:
                return False
    else:
        first = _read_bytes(workspace / TRANS_REL)
        time.sleep(0.15)
        second = _read_bytes(workspace / TRANS_REL)
        if first != second:
            return False

    command = "\n".join(pending).strip()
    if not command:
        return False

    if not mgr.set_approving(workspace, True):
        return False

    if async_approve:
        threading.Thread(
            target=_execute_or_deny_shell_command,
            args=(workspace, command, approver, mgr),
            daemon=True,
        ).start()
    else:
        _execute_or_deny_shell_command(workspace, command, approver, mgr)
    return True


def run_once(workspaces, approver, mgr: SessionManager, idle_timeout: float, wait_s: float = 30.0) -> None:
    deadline = time.time() + (idle_timeout if idle_timeout > 0 else wait_s)
    for ws in workspaces:
        tick_shell(ws, approver, mgr, idle_timeout)
    while time.time() < deadline:
        busy = False
        for ws in workspaces:
            sess = mgr.peek(ws)
            if sess is not None and sess.running:
                busy = True
        if not busy:
            break
        time.sleep(0.25)
        for ws in workspaces:
            tick_shell(ws, approver, mgr, idle_timeout)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Gemini file side-channel pseudo-interactive shell")
    p.add_argument("--tasks-root", default=str(Path.home() / ".gemini" / "tasks"))
    p.add_argument("--account", action="append", default=[], help="account dir under tasks-root (repeatable)")
    p.add_argument("--interval", type=float, default=1.0, help="watch interval seconds")
    p.add_argument("--once", action="store_true", help="tick once and exit")
    p.add_argument("--wait-after-tick", action="store_true", help="with --once: wait until in-flight command settles")
    p.add_argument("--wait-timeout", type=float, default=120.0, help="max seconds --once --wait-after-tick waits")
    p.add_argument("--stop-after-idle", type=float, default=0.0, help="exit watch loop after N seconds of no activity")
    p.add_argument("--seed-shell", action="store_true", help="(re)write .shell console/state/PROTOCOL into workspaces")
    p.add_argument("--policy", choices=["ask", "allow_all", "deny_all", "allowlist"], default=None)
    p.add_argument("--allow-command", action="append", default=[])
    p.add_argument("--extra-root", action="append", default=[])
    p.add_argument("--config", default="")
    p.add_argument("--test-workspace", default="", help="act on this single dir instead of discovery")
    p.add_argument("--shell", default="cmd.exe", help="shell executable for the persistent session")
    p.add_argument("--idle-timeout", type=float, default=0.0, help="note when a running command is silent this many seconds")
    p.add_argument("--quiet", action="store_true")
    return p


def iter_workspaces(args) -> list:
    tasks_root = Path(args.tasks_root)
    accounts = list(args.account) or ["*"]
    test_ws = args.test_workspace or None
    return list(bridge.discover_workspaces(tasks_root, accounts, test_ws))


def build_approver(args) -> bridge.Approver:
    if args.config:
        config_path = Path(args.config).expanduser().resolve()
        data_dir = config_path.parent
        data_dir.mkdir(parents=True, exist_ok=True)
    else:
        data_dir = bridge.ensure_data_dir()
        config_path = data_dir / "config.json"
    cfg = bridge.load_config(config_path)
    merged = {"policy": "ask", "allowlist": [], "extra_roots": []}
    merged.update(cfg)
    if args.policy:
        merged["policy"] = args.policy
    if args.allow_command:
        merged["allowlist"] = list(args.allow_command) + list(merged.get("allowlist", []))
    if args.extra_root:
        merged["extra_roots"] = list(args.extra_root) + list(merged.get("extra_roots", []))
    has_tty = bool(sys.stdin is not None and hasattr(sys.stdin, "isatty") and sys.stdin.isatty())
    import audit_logger

    audit_log = audit_logger.AuditLogger(
        data_dir=data_dir,
        retention_days=merged.get("audit_retention_days", audit_logger.DEFAULT_RETENTION_DAYS),
        log_fn=log,
    )
    return bridge.Approver(merged, config_path=config_path, interactive_cli_fallback=has_tty, audit_log=audit_log)


def main() -> int:
    global _QUIET
    args = build_parser().parse_args()
    _QUIET = args.quiet
    approver = build_approver(args)
    mgr = SessionManager(args.shell)

    if args.seed_shell:
        found = iter_workspaces(args)
        if not found:
            log("[shell] no workspaces found to seed")
            return 1
        for ws in found:
            ensure_shell_files(ws, force_protocol=True)
            log("[shell] seeded %s" % ws)
        if args.once:
            mgr.close_all()
            return 0
        if not args.quiet:
            print("[shell] version=%s policy=%s shell=%s" % (bridge.BRIDGE_VERSION, args.policy or "ask", args.shell))
            print("[shell] tasks_root=%s accounts=%s" % (args.tasks_root, list(args.account) or ["*"]))

    if args.once:
        ws_list = iter_workspaces(args)
        if not ws_list:
            log("[shell] no workspaces found")
            mgr.close_all()
            return 0
        if args.wait_after_tick:
            run_once(ws_list, approver, mgr, args.idle_timeout, args.wait_timeout)
        else:
            for ws in ws_list:
                tick_shell(ws, approver, mgr, args.idle_timeout)
        mgr.close_all()
        return 0

    if not args.quiet:
        print("[shell] version=%s policy=%s shell=%s" % (bridge.BRIDGE_VERSION, args.policy or "ask", args.shell))
        print("[shell] tasks_root=%s accounts=%s" % (args.tasks_root, list(args.account) or ["*"]))
    last_activity = time.time()
    while True:
        busy = False
        pending = False
        handled = 0
        for ws in iter_workspaces(args):
            ensure_shell_files(ws, force_protocol=False)
            if tick_shell(ws, approver, mgr, args.idle_timeout):
                handled += 1
            sess = mgr.peek(ws)
            if sess is not None and sess.running:
                busy = True
            if _pending_command_lines(ws) is not None:
                pending = True
        if handled:
            log("[shell] handled %d command(s)" % handled)
        if handled or busy or pending:
            last_activity = time.time()
        if args.stop_after_idle > 0 and (time.time() - last_activity) >= args.stop_after_idle:
            log("[shell] no activity for %.0fs, exiting" % args.stop_after_idle)
            break
        time.sleep(max(0.2, args.interval))
    mgr.close_all()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[shell] stopped")
        sys.exit(0)
