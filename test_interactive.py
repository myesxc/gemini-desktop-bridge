#!/usr/bin/env python3
"""End-to-end self test for the single-file pseudo-interactive shell.

Exercises the .shell/console.txt protocol against throwaway workspaces under
test/: seeding, a one-shot run in --once --wait-after-tick mode, the allow_all
watch loop with a persistent session (cd state must survive between commands),
and a deny_all rejection. Never touches the real .gemini task workspaces.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / "interactive_shell.py"

MARK_END = "[END]"
MARK_READY = "[READY]"


def new_ws(name: str) -> Path:
    d = ROOT / "test" / name
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True)
    return d


def seed(ws: Path) -> None:
    r = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--seed-shell",
            "--once",
            "--test-workspace",
            str(ws),
            "--quiet",
        ],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    check(r.returncode == 0, "seed exit 0 (stderr=%r)" % r.stderr)
    check((ws / ".shell" / "console.txt").is_file(), "seed wrote console.txt")
    check((ws / ".shell" / "PROTOCOL.md").is_file(), "seed wrote PROTOCOL.md")
    check((ws / ".shell" / "state.json").is_file(), "seed wrote state.json")


def append_command(ws: Path, cmd: str) -> None:
    console = ws / ".shell" / "console.txt"
    with console.open("a", encoding="utf-8") as fh:
        fh.write(cmd.rstrip("\n") + "\n")


def console_text(ws: Path) -> str:
    return (ws / ".shell" / "console.txt").read_text(encoding="utf-8", errors="replace")


def wait_until(cond, timeout: float = 30.0, label: str = "") -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if cond():
                return
        except Exception:
            pass
        time.sleep(0.2)
    raise AssertionError("timeout waiting for " + label)


def check(cond: bool, label: str) -> None:
    if not cond:
        raise AssertionError("FAIL: " + label)
    print("[ok] " + label)


def run_once(ws: Path, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--once",
            "--wait-after-tick",
            "--test-workspace",
            str(ws),
            "--wait-timeout",
            "30",
            *extra,
        ],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )


def test_seed_and_once() -> None:
    ws = new_ws("shell_run_once")
    seed(ws)
    append_command(ws, "echo hello-shell-bridge")

    r = run_once(ws, "--policy", "allow_all", "--quiet")
    check(r.returncode == 0, "single run exit 0 (stdout=%r stderr=%r)" % (r.stdout, r.stderr))

    text = console_text(ws)
    check("hello-shell-bridge" in text, "command output streamed into console")
    check("RUNNING" in text, "RUNNING marker appeared")
    check(
        text.rstrip("\n").endswith("[END]\n[READY]"),
        "transcript tail is [END] then [READY]",
    )


def test_deny() -> None:
    ws = new_ws("shell_run_deny")
    seed(ws)
    append_command(ws, "echo must-not-run")

    r = run_once(ws, "--policy", "deny_all", "--quiet")
    check(r.returncode == 0, "denied run exit 0")
    text = console_text(ws)
    check("denied: echo must-not-run" in text, "denial note written to console")
    check(text.rstrip("\n").endswith("[END]\n[READY]"), "denial also closes with [END] [READY]")


def test_persistent_watch() -> None:
    ws = new_ws("shell_run_persist")
    (ws / "sub").mkdir(parents=True)
    seed(ws)

    proc = subprocess.Popen(
        [
            sys.executable,
            str(SCRIPT),
            "--test-workspace",
            str(ws),
            "--policy",
            "allow_all",
            "--interval",
            "0.25",
            "--stop-after-idle",
            "8",
            "--quiet",
        ],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        wait_until(lambda: MARK_READY in console_text(ws), label="initial [READY]")

        append_command(ws, "cd sub")
        wait_until(
            lambda: console_text(ws).count(MARK_END) >= 1
            and console_text(ws).rstrip("\n").endswith("[END]\n[READY]"),
            label="first command settled",
        )

        append_command(ws, "cd")
        wait_until(
            lambda: console_text(ws).count(MARK_END) >= 2
            and console_text(ws).rstrip("\n").endswith("[END]\n[READY]"),
            label="second command settled",
        )

        text = console_text(ws)
        block = text[text.rfind("[RUNNING]") : text.rfind("[END]")]
        check("sub" in block, "cd state persisted across commands (pw is inside sub)")
        check(text.count(MARK_END) == 2, "exactly two completed command rounds")
    finally:
        proc.wait(timeout=20)
    check(proc.returncode == 0, "watch loop exited cleanly via --stop-after-idle")


def test_scroll_and_no_trailing_newline() -> None:
    ws = new_ws("shell_scroll_no_nl")
    seed(ws)
    append_command(
        ws,
        'python -c "import sys; print(\'\\n\'.join(f\'line-{i}\' for i in range(60))); sys.stdout.write(\'15,507\')"',
    )

    r = run_once(ws, "--policy", "allow_all", "--quiet")
    check(r.returncode == 0, "scroll+no-nl run exit 0")
    text = console_text(ws)
    check("line-59" in text, "scroll output line-59 present")
    check("15,507" in text, "no-trailing-newline tail 15,507 present")
    check("shell session exited" not in text, "sentinel matched cleanly without timeout/exit fallback")
    check(text.rstrip("\n").endswith("[END]\n[READY]"), "scroll+no-nl ends with [END] [READY]")


def main() -> int:
    test_seed_and_once()
    test_deny()
    test_persistent_watch()
    test_scroll_and_no_trailing_newline()
    print("ALL PASS")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AssertionError as exc:
        print(str(exc))
        sys.exit(1)
