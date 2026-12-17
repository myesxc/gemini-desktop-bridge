#!/usr/bin/env python3
"""Pure-stdlib Windows System Tray (Notification Area) icon controller.

Uses Win32 `Shell_NotifyIconW` via `ctypes` on a dedicated background message-pump
thread — zero third-party dependencies (`pystray` / `Pillow` not required).
"""

from __future__ import annotations

import ctypes
import os
import struct
import sys
import threading
import zlib
from ctypes import wintypes
from typing import Callable, Optional

if os.name == "nt":
    LRESULT = ctypes.c_ssize_t
    WPARAM = ctypes.c_size_t
    LPARAM = ctypes.c_ssize_t
    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, WPARAM, LPARAM)

    WM_DESTROY = 0x0002
    WM_CLOSE = 0x0010
    WM_NULL = 0x0000
    WM_COMMAND = 0x0111
    WM_LBUTTONUP = 0x0202
    WM_LBUTTONDBLCLK = 0x0203
    WM_RBUTTONUP = 0x0205
    WM_CONTEXTMENU = 0x007B
    WM_APP = 0x8000
    WM_TRAYICON = WM_APP + 42

    NIM_ADD = 0x00000000
    NIM_MODIFY = 0x00000001
    NIM_DELETE = 0x00000002

    NIF_MESSAGE = 0x00000001
    NIF_ICON = 0x00000002
    NIF_TIP = 0x00000004
    NIF_INFO = 0x00000010

    NIIF_INFO = 0x00000001
    NIIF_NOSOUND = 0x00000010

    MF_STRING = 0x00000000
    MF_SEPARATOR = 0x00000800
    TPM_RIGHTBUTTON = 0x0002
    TPM_NONOTIFY = 0x0080
    TPM_RETURNCMD = 0x0100

    CMD_OPEN = 1001
    CMD_TOGGLE_PAUSE = 1002
    CMD_RESET_CLOSE = 1003
    CMD_EXIT = 1004

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class WNDCLASSW(ctypes.Structure):
        _fields_ = [
            ("style", wintypes.UINT),
            ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON),
            ("hCursor", wintypes.HANDLE),
            ("hbrBackground", wintypes.HBRUSH),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
        ]

    class NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hWnd", wintypes.HWND),
            ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT),
            ("hIcon", wintypes.HICON),
            ("szTip", wintypes.WCHAR * 128),
            ("dwState", wintypes.DWORD),
            ("dwStateMask", wintypes.DWORD),
            ("szInfo", wintypes.WCHAR * 256),
            ("uTimeoutOrVersion", wintypes.UINT),
            ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", wintypes.DWORD),
            ("guidItem", GUID),
            ("hBalloonIcon", wintypes.HICON),
        ]


def render_tray_png_bytes(size: int = 32) -> bytes:
    """Generate a 32x32 RGBA PNG icon in pure stdlib for `CreateIconFromResourceEx`."""
    rows = []
    cx = (size - 1) / 2.0
    cy = (size - 1) / 2.0
    rad = size * 0.44
    corner = size * 0.22

    for y in range(size):
        row = bytearray([0])
        for x in range(size):
            dx = max(abs(x - cx) - (rad - corner), 0.0)
            dy = max(abs(y - cy) - (rad - corner), 0.0)
            dist = (dx * dx + dy * dy) ** 0.5 - corner
            if dist > 0.6:
                row.extend((0, 0, 0, 0))
                continue
            alpha = 255 if dist < -0.5 else int(255 * max(0.0, min(1.0, 0.6 - dist)))
            r, g, b = (51, 65, 85) if dist > -size * 0.05 else (24, 34, 52)
            nx = x / float(size)
            ny = y / float(size)
            if 0.19 <= nx <= 0.31 and 0.27 <= ny <= 0.73:
                r, g, b = (56, 189, 248)
            elif 0.69 <= nx <= 0.81 and 0.27 <= ny <= 0.73:
                r, g, b = (52, 211, 153)
            elif 0.31 <= nx <= 0.69 and 0.44 <= ny <= 0.56:
                r, g, b = (248, 250, 252)
            if abs(nx - 0.5) + abs(ny - 0.5) <= 0.13:
                r, g, b = (255, 255, 255) if (abs(nx - 0.5) + abs(ny - 0.5) <= 0.07) else (56, 189, 248)
            row.extend((r, g, b, alpha))
        rows.append(bytes(row))

    raw_data = b"".join(rows)

    def _chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(raw_data, 9)) + _chunk(b"IEND", b"")


class SystemTrayIcon:
    """Non-blocking Windows notification area icon with dynamic localized context menu."""

    def __init__(
        self,
        tooltip_getter: Callable[[], str],
        menu_labels_getter: Callable[[], dict],
        on_open: Callable[[], None],
        on_toggle_pause: Callable[[], None],
        on_reset_close_pref: Callable[[], None],
        on_exit: Callable[[], None],
    ):
        self.tooltip_getter = tooltip_getter
        self.menu_labels_getter = menu_labels_getter
        self.on_open = on_open
        self.on_toggle_pause = on_toggle_pause
        self.on_reset_close_pref = on_reset_close_pref
        self.on_exit = on_exit

        self._hwnd: Optional[int] = None
        self._hicon: Optional[int] = None
        self._owns_hicon = False
        self._thread: Optional[threading.Thread] = None
        self._ready_event = threading.Event()
        self._running = False
        self._wndproc_ref = None
        self._msg_taskbar_created = 0

    @property
    def is_running(self) -> bool:
        return self._running and self._hwnd is not None

    def start(self) -> bool:
        if os.name != "nt":
            return False
        if self._running:
            return True
        self._ready_event.clear()
        self._thread = threading.Thread(target=self._message_loop, name="gdb-tray-thread", daemon=True)
        self._thread.start()
        self._ready_event.wait(timeout=3.0)
        return self.is_running

    def stop(self) -> None:
        if os.name != "nt":
            return
        hwnd = self._hwnd
        self._running = False
        if hwnd:
            try:
                ctypes.windll.user32.PostMessageW(wintypes.HWND(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0))
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            if threading.current_thread() is not self._thread:
                self._thread.join(timeout=1.5)
        self._hwnd = None

    def update_tooltip(self) -> None:
        if os.name != "nt" or not self.is_running:
            return
        try:
            nid = self._build_nid(uFlags=NIF_TIP)
            nid.szTip = (self.tooltip_getter() or "Gemini Desktop Bridge")[:127]
            ctypes.windll.shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))
        except Exception:
            pass

    def show_balloon(self, title: str, message: str) -> None:
        if os.name != "nt" or not self.is_running:
            return
        try:
            nid = self._build_nid(uFlags=NIF_INFO | NIF_TIP)
            nid.szTip = (self.tooltip_getter() or "Gemini Desktop Bridge")[:127]
            nid.szInfoTitle = (title or "Gemini Desktop Bridge")[:63]
            nid.szInfo = (message or "")[:255]
            nid.dwInfoFlags = NIIF_INFO | NIIF_NOSOUND
            nid.uTimeoutOrVersion = 3000
            ctypes.windll.shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))
        except Exception:
            pass

    def _load_hicon(self) -> int:
        user32 = ctypes.windll.user32
        shell32 = ctypes.windll.shell32

        user32.CreateIconFromResourceEx.argtypes = [
            ctypes.c_char_p,
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.UINT,
        ]
        user32.CreateIconFromResourceEx.restype = wintypes.HICON

        # 1. If packaged as EXE, try extracting the embedded multi-size icon first
        if getattr(sys, "frozen", False):
            small_icon = wintypes.HICON()
            try:
                cnt = shell32.ExtractIconExW(sys.executable, 0, None, ctypes.byref(small_icon), 1)
                if cnt > 0 and small_icon.value:
                    self._owns_hicon = True
                    return int(small_icon.value)
            except Exception:
                pass

        # 2. Create HICON directly in memory from PNG bytes (supported on Windows Vista+)
        try:
            png_bytes = render_tray_png_bytes(32)
            hicon = user32.CreateIconFromResourceEx(png_bytes, len(png_bytes), True, 0x00030000, 32, 32, 0)
            if hicon:
                self._owns_hicon = True
                return int(hicon)
        except Exception:
            pass

        # 3. Fallback to standard IDI_APPLICATION system icon
        self._owns_hicon = False
        user32.LoadIconW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR]
        user32.LoadIconW.restype = wintypes.HICON
        return int(user32.LoadIconW(None, ctypes.cast(32512, wintypes.LPCWSTR)) or 0)

    def _build_nid(self, uFlags: int) -> "NOTIFYICONDATAW":
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = wintypes.HWND(self._hwnd)
        nid.uID = 1
        nid.uFlags = uFlags
        nid.uCallbackMessage = WM_TRAYICON
        if self._hicon:
            nid.hIcon = wintypes.HICON(self._hicon)
        return nid

    def _register_icon(self) -> bool:
        nid = self._build_nid(uFlags=NIF_ICON | NIF_MESSAGE | NIF_TIP)
        nid.szTip = (self.tooltip_getter() or "Gemini Desktop Bridge")[:127]
        return bool(ctypes.windll.shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)))

    def _unregister_icon(self) -> None:
        if self._hwnd:
            try:
                nid = self._build_nid(uFlags=0)
                ctypes.windll.shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
            except Exception:
                pass

    def _show_context_menu(self, hwnd: int) -> None:
        user32 = ctypes.windll.user32
        user32.CreatePopupMenu.restype = wintypes.HMENU
        user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
        user32.SetMenuDefaultItem.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.UINT]
        user32.TrackPopupMenu.argtypes = [
            wintypes.HMENU,
            wintypes.UINT,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.HWND,
            ctypes.c_void_p,
        ]
        user32.TrackPopupMenu.restype = wintypes.BOOL
        user32.DestroyMenu.argtypes = [wintypes.HMENU]

        labels = self.menu_labels_getter()
        hmenu = user32.CreatePopupMenu()
        if not hmenu:
            return
        try:
            user32.AppendMenuW(hmenu, MF_STRING, CMD_OPEN, labels.get("open", "Open Console"))
            user32.SetMenuDefaultItem(hmenu, CMD_OPEN, 0)
            user32.AppendMenuW(hmenu, MF_STRING, CMD_TOGGLE_PAUSE, labels.get("pause", "Pause"))
            if labels.get("show_reset_close"):
                user32.AppendMenuW(hmenu, MF_STRING, CMD_RESET_CLOSE, labels.get("reset_close", "Reset Close Prompt"))
            user32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)
            user32.AppendMenuW(hmenu, MF_STRING, CMD_EXIT, labels.get("exit", "Exit"))

            pt = wintypes.POINT()
            user32.GetCursorPos(ctypes.byref(pt))
            user32.SetForegroundWindow(wintypes.HWND(hwnd))
            cmd = int(
                user32.TrackPopupMenu(
                    hmenu,
                    TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                    pt.x,
                    pt.y,
                    0,
                    wintypes.HWND(hwnd),
                    None,
                )
            )
            user32.PostMessageW(wintypes.HWND(hwnd), WM_NULL, WPARAM(0), LPARAM(0))
        finally:
            user32.DestroyMenu(hmenu)

        if cmd == CMD_OPEN:
            self.on_open()
        elif cmd == CMD_TOGGLE_PAUSE:
            self.on_toggle_pause()
        elif cmd == CMD_RESET_CLOSE:
            self.on_reset_close_pref()
        elif cmd == CMD_EXIT:
            self.on_exit()

    def _message_loop(self) -> None:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32

        kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        kernel32.GetModuleHandleW.restype = wintypes.HMODULE
        user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
        user32.DefWindowProcW.restype = LRESULT
        user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
        user32.RegisterClassW.restype = wintypes.ATOM
        user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
        user32.CreateWindowExW.argtypes = [
            wintypes.DWORD,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.HWND,
            wintypes.HMENU,
            wintypes.HINSTANCE,
            wintypes.LPVOID,
        ]
        user32.CreateWindowExW.restype = wintypes.HWND
        user32.DestroyWindow.argtypes = [wintypes.HWND]
        user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
        user32.PostQuitMessage.argtypes = [ctypes.c_int]
        user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
        user32.GetMessageW.restype = wintypes.BOOL
        user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
        user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
        user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
        user32.RegisterWindowMessageW.restype = wintypes.UINT

        self._msg_taskbar_created = int(user32.RegisterWindowMessageW("TaskbarCreated") or 0)
        hinst = kernel32.GetModuleHandleW(None)
        cls_name = f"GeminiDesktopBridgeTray_{os.getpid()}_{threading.get_ident()}"

        def _wnd_proc(hwnd: int, msg: int, wparam: int, lparam: int) -> int:
            if msg == WM_TRAYICON:
                ev = int(lparam) & 0xFFFF
                if ev in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                    self.on_open()
                    return 0
                if ev in (WM_RBUTTONUP, WM_CONTEXTMENU):
                    self._show_context_menu(hwnd)
                    return 0
            elif self._msg_taskbar_created and msg == self._msg_taskbar_created:
                self._register_icon()
                return 0
            elif msg == WM_CLOSE:
                self._unregister_icon()
                user32.DestroyWindow(wintypes.HWND(hwnd))
                return 0
            elif msg == WM_DESTROY:
                user32.PostQuitMessage(0)
                return 0
            return int(user32.DefWindowProcW(wintypes.HWND(hwnd), msg, WPARAM(wparam), LPARAM(lparam)))

        self._wndproc_ref = WNDPROC(_wnd_proc)
        wc = WNDCLASSW()
        wc.lpfnWndProc = self._wndproc_ref
        wc.hInstance = hinst
        wc.lpszClassName = cls_name
        user32.RegisterClassW(ctypes.byref(wc))

        hwnd = user32.CreateWindowExW(0, cls_name, "GeminiDesktopBridgeTray", 0, 0, 0, 0, 0, None, None, hinst, None)
        if not hwnd:
            self._ready_event.set()
            return

        self._hwnd = int(hwnd)
        self._hicon = self._load_hicon()
        self._running = self._register_icon()
        self._ready_event.set()

        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

        self._unregister_icon()
        if self._owns_hicon and self._hicon:
            try:
                user32.DestroyIcon(wintypes.HICON(self._hicon))
            except Exception:
                pass
        self._hicon = None
        self._hwnd = None
        self._running = False
        try:
            user32.UnregisterClassW(cls_name, hinst)
        except Exception:
            pass
