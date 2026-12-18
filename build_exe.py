#!/usr/bin/env python3
"""Build standalone dependency-free single-file Windows EXE (`GeminiDesktopBridge.exe`).

1. Generates a multi-resolution Windows `.ico` (`build/app.ico`) using pure stdlib (`zlib` + `struct`).
2. Packages `daemon.py` + Tkinter GUI + optional `pywinpty` ConPTY binaries into a single
   standalone `.exe` (`dist/GeminiDesktopBridge.exe` and `./GeminiDesktopBridge.exe`).
"""

from __future__ import annotations

import importlib.util
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
EXE_NAME = "GeminiDesktopBridge"


def _make_png_rgba(size: int) -> bytes:
    """Render a clean dark-slate & cyan/emerald Gemini Desktop Bridge icon frame at `size x size`."""
    rows = []
    cx = (size - 1) / 2.0
    cy = (size - 1) / 2.0
    rad = size * 0.44
    corner = size * 0.22

    for y in range(size):
        row = bytearray([0])  # PNG filter type 0 (None)
        for x in range(size):
            # Rounded square SDF
            dx = max(abs(x - cx) - (rad - corner), 0.0)
            dy = max(abs(y - cy) - (rad - corner), 0.0)
            dist = (dx * dx + dy * dy) ** 0.5 - corner
            if dist > 0.6:
                row.extend((0, 0, 0, 0))
                continue

            alpha = 255 if dist < -0.5 else int(255 * max(0.0, min(1.0, 0.6 - dist)))
            # Base dark slate (#1e293b) with subtle border (#334155)
            if dist > -size * 0.045:
                r, g, b = (51, 65, 85)
            else:
                r, g, b = (24, 34, 52)

            nx = x / float(size)
            ny = y / float(size)

            # Left cyan pillar (#38bdf8)
            if 0.19 <= nx <= 0.31 and 0.27 <= ny <= 0.73:
                r, g, b = (56, 189, 248)
            # Right emerald pillar (#34d399)
            elif 0.69 <= nx <= 0.81 and 0.27 <= ny <= 0.73:
                r, g, b = (52, 211, 153)
            # Center bridge crossbar (#f8fafc)
            elif 0.31 <= nx <= 0.69 and 0.44 <= ny <= 0.56:
                r, g, b = (248, 250, 252)

            # Center diamond spark
            if abs(nx - 0.5) + abs(ny - 0.5) <= 0.13:
                if abs(nx - 0.5) + abs(ny - 0.5) <= 0.07:
                    r, g, b = (255, 255, 255)
                else:
                    r, g, b = (56, 189, 248)

            row.extend((r, g, b, alpha))
        rows.append(bytes(row))

    raw_data = b"".join(rows)

    def _chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(raw_data, level=9)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def write_multi_size_ico(dest: Path) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    sizes = (16, 32, 48, 256)
    pngs = [_make_png_rgba(s) for s in sizes]

    header = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries = []
    for s, data in zip(sizes, pngs):
        w_byte = 0 if s >= 256 else s
        h_byte = 0 if s >= 256 else s
        entries.append(struct.pack("<BBBBHHII", w_byte, h_byte, 0, 0, 1, 32, len(data), offset))
        offset += len(data)

    dest.write_bytes(header + b"".join(entries) + b"".join(pngs))
    return dest


def main() -> int:
    if importlib.util.find_spec("PyInstaller") is None:
        print("[build] PyInstaller is not installed. Run: pip install pyinstaller", file=sys.stderr)
        return 1

    ico_path = write_multi_size_ico(ROOT / "build" / "app.ico")
    print(f"[build] generated icon: {ico_path}")

    stage_dir = ROOT / "build" / "dist_stage"
    shutil.rmtree(stage_dir, ignore_errors=True)
    stage_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--distpath",
        str(stage_dir),
        "--name",
        EXE_NAME,
        "--icon",
        str(ico_path),
    ]

    if importlib.util.find_spec("winpty") is not None:
        cmd.extend(["--collect-all", "winpty"])
        print("[build] bundling native pywinpty (ConPTY) binaries")

    for mod in (
        "audit_logger",
        "auto_reviewer",
        "bridge",
        "gui_console",
        "i18n",
        "interactive_shell",
        "mcp_manager",
        "mcp_stdio_client",
        "policy_engine",
        "tray_icon",
        "workspace_resolver",
    ):
        cmd.extend(["--hidden-import", mod])

    cmd.append(str(ROOT / "daemon.py"))
    print("[build] running:", " ".join(cmd))
    cp = subprocess.run(cmd, cwd=str(ROOT))
    if cp.returncode != 0:
        return cp.returncode

    staged_exe = stage_dir / f"{EXE_NAME}.exe"
    if not staged_exe.is_file():
        print("[build] ERROR: expected output EXE not found:", staged_exe, file=sys.stderr)
        return 1

    def _deploy_exe(target: Path) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        old_bak = target.with_name(target.name + ".old")
        if old_bak.exists():
            try:
                old_bak.unlink()
            except OSError:
                pass
        try:
            shutil.copy2(staged_exe, target)
            print(f"[build] deployed standalone EXE to: {target}")
            return
        except PermissionError:
            pass
        # Windows allows renaming a currently running EXE so the new EXE can take its exact path
        try:
            if target.exists():
                target.replace(old_bak)
            shutil.copy2(staged_exe, target)
            print(f"[build] hot-replaced running EXE at: {target} (previous moved to {old_bak.name})")
        except OSError as exc:
            print(f"[build] note: {target} is locked ({exc}); fresh build is at {staged_exe}")

    dist_exe = ROOT / "dist" / f"{EXE_NAME}.exe"
    root_copy = ROOT / f"{EXE_NAME}.exe"
    _deploy_exe(dist_exe)
    _deploy_exe(root_copy)

    size_mb = staged_exe.stat().st_size / (1024 * 1024)
    print(f"[build] SUCCESS: {dist_exe} ({size_mb:.2f} MB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
