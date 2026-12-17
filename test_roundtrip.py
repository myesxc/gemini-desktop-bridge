#!/usr/bin/env python3
"""End-to-end self test for gemini-desktop-bridge.

Builds a throwaway workspace under test/roundtrip_run, writes request packets,
runs bridge.py --once against it, and asserts the result packets. Also checks
that an allowlisted-policy denial refuses a command. Never touches the real
.gemini task workspaces.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BRIDGE = ROOT / "bridge.py"
TEST_DIR = ROOT / "test" / "roundtrip_run"


def reset_workspace() -> None:
    if TEST_DIR.exists():
        shutil.rmtree(TEST_DIR)
    (TEST_DIR / ".mcp" / "req").mkdir(parents=True)
    (TEST_DIR / ".mcp" / "res").mkdir(parents=True)


def write_req(req_id: str, payload: dict) -> None:
    (TEST_DIR / ".mcp" / "req" / (req_id + ".json")).write_text(
        json.dumps(payload, ensure_ascii=False),
        encoding="utf-8",
    )


def run_bridge(*extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            sys.executable,
            str(BRIDGE),
            "--once",
            "--test-workspace",
            str(TEST_DIR),
            *extra,
        ],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )


def read_res(req_id: str):
    path = TEST_DIR / ".mcp" / "res" / (req_id + ".json")
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def wait_for_res(req_id: str, tries: int = 30) -> dict:
    for _ in range(tries):
        res = read_res(req_id)
        if res is not None:
            return res
        time_sleep(0.2)
    raise AssertionError("result never appeared for %s" % req_id)


def time_sleep(secs: float) -> None:
    import time

    time.sleep(secs)


def check(cond: bool, label: str) -> None:
    if not cond:
        raise AssertionError("FAIL: " + label)
    print("[ok] " + label)


def test_roundtrip() -> None:
    reset_workspace()
    write_req("t-echo", {"id": "t-echo", "tool": "echo", "params": {"text": "hello-from-file-bus"}})
    write_req(
        "t-cmd",
        {
            "id": "t-cmd",
            "tool": "run_command",
            "params": {"command": 'python -c "import sys; print(\'bridge-ok-\' + sys.platform)"', "timeout_ms": 15000},
        },
    )

    r = run_bridge("--policy", "allow_all")
    check(r.returncode == 0, "bridge exit 0 (stdout=%r stderr=%r)" % (r.stdout, r.stderr))
    check("request id=t-echo tool=echo" in r.stdout, "console logs request pickup")
    check("exec id=t-cmd" in r.stdout, "console logs executed command")
    check('command=python -c' in r.stdout, "console log includes the command text")
    check("done id=t-cmd" in r.stdout and "exit=0" in r.stdout, "console logs completion with exit code")

    echo = wait_for_res("t-echo")
    check(echo["tool"] == "echo" and echo["ok"] is True, "echo result ok")
    check(echo["result"]["text"] == "hello-from-file-bus", "echo roundtrip content")

    cmd = wait_for_res("t-cmd")
    check(cmd["tool"] == "run_command" and cmd["ok"] is True, "run_command result ok")
    check(cmd["result"]["exit_code"] == 0, "run_command exit_code 0")
    check("bridge-ok-" in cmd["result"]["stdout"], "run_command stdout captured")


def test_denial() -> None:
    reset_workspace()
    write_req("t-denied", {"id": "t-denied", "tool": "run_command", "params": {"command": "calc"}})
    r = run_bridge("--policy", "allowlist", "--allow-command", "dir")
    check(r.returncode == 0, "denied-run exit 0")
    check("denied id=t-denied" in r.stdout, "console logs command denial")
    denied = wait_for_res("t-denied")
    check(denied["ok"] is False, "denied command returns ok:false")
    check("not approved" in (denied.get("error") or ""), "denied error text mentions approval")


def test_seed() -> None:
    if (TEST_DIR / ".mcp" / "manifest.json").exists():
        (TEST_DIR / ".mcp" / "manifest.json").unlink()
    if (TEST_DIR / ".mcp" / "PROTOCOL.md").exists():
        (TEST_DIR / ".mcp" / "PROTOCOL.md").unlink()
    r = subprocess.run(
        [sys.executable, str(BRIDGE), "--seed", "--once", "--test-workspace", str(TEST_DIR), "--quiet"],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    check(r.returncode == 0, "seed exit 0")
    check((TEST_DIR / ".mcp" / "manifest.json").is_file(), "seed wrote manifest.json")
    check((TEST_DIR / ".mcp" / "PROTOCOL.md").is_file(), "seed wrote PROTOCOL.md")
    manifest = json.loads((TEST_DIR / ".mcp" / "manifest.json").read_text(encoding="utf-8"))
    names = {t["name"] for t in manifest["tools"]}
    check({"run_command", "echo", "list_dir", "read_file"} <= names, "manifest lists all tools")


def main() -> int:
    test_roundtrip()
    test_denial()
    test_seed()
    print("ALL PASS")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AssertionError as exc:
        print(str(exc))
        sys.exit(1)
