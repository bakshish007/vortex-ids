#!/usr/bin/env python3
"""
================================================================================
AegisCampus IDS — SOC Console Desktop GUI Launcher
================================================================================
Launches the Next.js SOC Console in a native standalone Chromium Desktop App
window (Microsoft Edge or Google Chrome --app mode) with zero browser chrome.

Behavior:
- By default (`python soc_gui.py`), checks if the SOC frontend URL is already
  responding. If not running yet, starts `npm run dev` automatically and cleans
  up that Next.js child process when the desktop window is closed.
- With `--wait-only` (used by `start-system.*`), waits up to `--timeout` seconds
  for the already-launched Next.js server to become ready, then opens the window.
================================================================================
"""

import argparse
import ctypes
import importlib
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import webbrowser

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SOC_ICO_PATH = os.path.join(SCRIPT_DIR, "public", "soc-icon.ico")


def find_chromium_app_browser():
    """Locate Microsoft Edge or Google Chrome for standalone --app mode."""
    candidates = [
        shutil.which("msedge"),
        shutil.which("chrome"),
        shutil.which("google-chrome"),
        shutil.which("chromium"),
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe"),
        os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


def is_url_ready(url: str, timeout: float = 1.5) -> bool:
    """Return True if target HTTP URL accepts connections and responds."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "AegisSocLauncher"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 500
    except Exception:
        return False


def is_port_open(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def wait_for_url(url: str, timeout: float = 45.0) -> bool:
    """Poll URL until HTTP responds or timeout expires."""
    deadline = time.monotonic() + max(1.0, timeout)
    while time.monotonic() < deadline:
        if is_url_ready(url, timeout=1.5):
            return True
        time.sleep(0.4)
    return False


def start_nextjs_dev():
    """Start `npm run dev` inside frontend/ directory if standalone launch requested."""
    npm_cmd = "npm.cmd" if sys.platform == "win32" else "npm"
    return subprocess.Popen(
        [npm_cmd, "run", "dev"],
        cwd=SCRIPT_DIR,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


_RETAINED_ICONS = []


def set_process_app_user_model_id(app_id: str):
    """Assign a unique Windows AppUserModelID so Taskbar separates GUI from python.exe."""
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(app_id)
    except Exception:
        pass


def apply_win32_window_icon_async(ico_path: str, title_match: str, win_ref=None):
    """Apply pixel-matched HiDPI .ico (class + window icons + dark titlebar) on Windows."""
    if sys.platform != "win32" or not os.path.isfile(ico_path):
        return

    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        pass

    def worker():
        u32 = ctypes.windll.user32
        u32.LoadImageW.restype = ctypes.c_void_p
        u32.LoadImageW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
        u32.SendMessageW.restype = ctypes.c_ssize_t
        u32.SendMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_void_p]
        u32.SetClassLongPtrW.restype = ctypes.c_void_p
        u32.SetClassLongPtrW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
        u32.IsWindowVisible.argtypes = [ctypes.c_void_p]
        u32.GetWindowTextW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int]

        WM_SETICON = 0x0080
        ICON_SMALL, ICON_BIG = 0, 1
        GCLP_HICON, GCLP_HICONSM = -14, -34
        IMAGE_ICON, LR_LOADFROMFILE = 1, 0x0010

        sm_px = max(16, u32.GetSystemMetrics(49))  # SM_CXSMICON (24 at 150% DPI)
        lg_px = max(32, u32.GetSystemMetrics(11))  # SM_CXICON (48 at 150% DPI)

        h_sm = u32.LoadImageW(None, ico_path, IMAGE_ICON, sm_px, sm_px, LR_LOADFROMFILE)
        h_lg = u32.LoadImageW(None, ico_path, IMAGE_ICON, lg_px, lg_px, LR_LOADFROMFILE)
        if not h_sm and not h_lg:
            return
        _RETAINED_ICONS.extend([h for h in (h_sm, h_lg) if h])

        def stamp_hwnd(hwnd: int):
            if h_sm:
                u32.SetClassLongPtrW(hwnd, GCLP_HICONSM, h_sm)
                u32.SendMessageW(hwnd, WM_SETICON, ICON_SMALL, h_sm)
            if h_lg:
                u32.SetClassLongPtrW(hwnd, GCLP_HICON, h_lg)
                u32.SendMessageW(hwnd, WM_SETICON, ICON_BIG, h_lg)
            try:
                ctypes.windll.dwmapi.DwmSetWindowAttribute(
                    ctypes.c_void_p(hwnd), 20, ctypes.byref(ctypes.c_int(1)), 4
                )
            except Exception:
                pass

        if win_ref is not None:
            for _ in range(30):
                try:
                    native = getattr(win_ref, "native", None)
                    if native is not None:
                        hwnd = int(native.Handle.ToInt64())
                        if hwnd:
                            stamp_hwnd(hwnd)
                            return
                except Exception:
                    pass
                time.sleep(0.15)

        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
        hits = 0

        def enum_cb(hwnd, _lp):
            nonlocal hits
            if not u32.IsWindowVisible(hwnd):
                return True
            buf = ctypes.create_unicode_buffer(512)
            u32.GetWindowTextW(hwnd, buf, 512)
            if title_match.lower() in buf.value.lower():
                stamp_hwnd(hwnd)
                hits += 1
            return True

        cb = WNDENUMPROC(enum_cb)
        for _ in range(25):
            u32.EnumWindows(cb, 0)
            if hits >= 5:
                break
            time.sleep(0.4)

    threading.Thread(target=worker, daemon=True).start()


def launch_soc_window(url: str, window_size: str = "1280,820"):
    """Open the SOC Console inside a standalone Edge/Chrome --app desktop window."""
    browser_exe = find_chromium_app_browser()
    if not browser_exe:
        print(f"[!] Edge/Chrome not found; opening {url} in default browser.")
        webbrowser.open(url)
        return None, None

    tmp_profile = tempfile.mkdtemp(prefix="aegis_soc_ui_")
    cmd = [
        browser_exe,
        f"--app={url}",
        f"--window-size={window_size}",
        "--class=AegisSocConsole",
        f"--user-data-dir={tmp_profile}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    apply_win32_window_icon_async(SOC_ICO_PATH, "AEGIS // IDS SOC Console")
    return proc, tmp_profile


def confirm_exit_dialog(title: str, message: str) -> bool:
    """Show a native 'Are you sure you want to exit?' confirmation dialog."""
    if sys.platform == "win32":
        set_process_app_user_model_id("AegisCampus.IDS.SocConsole")
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except Exception:
            pass
        u32 = ctypes.windll.user32
        u32.MessageBoxW.restype = ctypes.c_int
        u32.MessageBoxW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint]
        flags = 0x00000004 | 0x00000020 | 0x00000100 | 0x00010000 | 0x00040000
        return u32.MessageBoxW(None, message, title, flags) == 6
    try:
        import tkinter as tk
        from tkinter import messagebox
        r = tk.Tk()
        r.withdraw()
        ans = messagebox.askyesno(title, message)
        r.destroy()
        return ans
    except Exception:
        return True


def run_pywebview_soc(
    url: str,
    title: str,
    ico_path: str,
    width: int,
    height: int,
    confirm_exit: bool = True,
) -> bool:
    """Host the SOC Console inside a native Edge WebView2 window with in-app exit modal."""
    try:
        webview = importlib.import_module("webview")
    except Exception:
        return False

    if sys.platform == "win32":
        set_process_app_user_model_id("AegisCampus.IDS.SocConsole")
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except Exception:
            pass

    win_holder = [None]
    confirmed = [not confirm_exit]

    class DesktopApi:
        def confirm_exit(self):
            confirmed[0] = True
            if win_holder[0] is not None:
                try:
                    win_holder[0].destroy()
                except Exception:
                    pass

    api = DesktopApi()
    win = webview.create_window(
        title,
        url=url,
        js_api=api,
        width=width,
        height=height,
        min_size=(540, 480),
        background_color="#09090b",
        text_select=True,
    )
    win_holder[0] = win

    def on_closing():
        if confirmed[0]:
            return True
        threading.Thread(
            target=lambda: win.evaluate_js("window.__aegisRequestExit && window.__aegisRequestExit()"),
            daemon=True,
        ).start()
        return False

    def on_started():
        apply_win32_window_icon_async(ico_path, title, win_ref=win)

    def on_shown():
        apply_win32_window_icon_async(ico_path, title, win_ref=win)

    win.events.closing += on_closing
    win.events.shown += on_shown
    webview.start(
        on_started,
        gui="edgechromium",
        icon=ico_path if os.path.isfile(ico_path) else None,
    )
    return True


def main():
    parser = argparse.ArgumentParser(description="AegisCampus IDS SOC Console Desktop GUI")
    parser.add_argument("--url", default="http://localhost:3000", help="SOC Console URL")
    parser.add_argument("--window-size", default="1280,820", help="Desktop window W,H")
    parser.add_argument("--wait-only", action="store_true", help="Do not auto-start Next.js; wait for existing server")
    parser.add_argument("--no-confirm-exit", action="store_true", help="Close immediately without exit confirmation prompt")
    parser.add_argument("--timeout", type=float, default=45.0, help="Seconds to wait for Next.js readiness")
    args, _unknown = parser.parse_known_args()

    parsed = urllib.parse.urlparse(args.url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    next_proc = None
    if not is_url_ready(args.url, timeout=1.0):
        if not args.wait_only and not is_port_open(host, port):
            print("[*] SOC Frontend not detected on port 3000 — starting Next.js server...")
            next_proc = start_nextjs_dev()
        else:
            print(f"[*] Waiting for SOC Console at {args.url}...")

        if not wait_for_url(args.url, timeout=args.timeout):
            print(f"[-] Timed out waiting for SOC Console at {args.url}")
            if next_proc is not None:
                next_proc.terminate()
            sys.exit(1)

    print(f"[+] Opening SOC Console Desktop GUI -> {args.url}")
    proc = None
    tmp_profile = None

    try:
        try:
            w_str, h_str = args.window_size.split(",", 1)
            win_w, win_h = int(w_str.strip()), int(h_str.strip())
        except Exception:
            win_w, win_h = 1280, 820

        hosted = run_pywebview_soc(
            url=args.url,
            title="AEGIS // IDS SOC Console",
            ico_path=SOC_ICO_PATH,
            width=win_w,
            height=win_h,
            confirm_exit=not args.no_confirm_exit,
        )
        if not hosted:
            while True:
                proc, tmp_profile = launch_soc_window(args.url, window_size=args.window_size)
                if proc is None:
                    break
                while proc.poll() is None:
                    time.sleep(0.25)
                if args.no_confirm_exit or confirm_exit_dialog(
                    "Confirm Exit — AEGIS // IDS SOC Console",
                    "Are you sure you want to exit AEGIS // IDS SOC Console?",
                ):
                    break
                if tmp_profile:
                    shutil.rmtree(tmp_profile, ignore_errors=True)
                    tmp_profile = None
    except KeyboardInterrupt:
        pass
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
        if next_proc is not None and next_proc.poll() is None:
            next_proc.terminate()
        if tmp_profile:
            shutil.rmtree(tmp_profile, ignore_errors=True)


if __name__ == "__main__":
    main()
