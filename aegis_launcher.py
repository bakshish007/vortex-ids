#!/usr/bin/env python3
"""
================================================================================
AegisCampus IDS — Unified System Manager & Single-Window Launcher
================================================================================
Replaces 5 separate terminal windows with a single managed Aegis Control Center
that launches Backend (:3001), SOC Frontend (:3000), Edge Agent (:55140),
SOC Console GUI, and Red Team Console GUI cleanly in hidden background processes,
multiplexes their logs into one searchable console, and tears down all child
process trees cleanly on exit.
================================================================================
"""

import argparse
import ctypes
import http.server
import importlib
import json
import os
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from collections import deque
from datetime import datetime

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
LAUNCHER_HTML_PATH = os.path.join(ROOT_DIR, "launcher_ui.html")
HUB_SVG_PATH = os.path.join(ROOT_DIR, "backend", "public", "hub-icon.svg")
HUB_PNG_PATH = os.path.join(ROOT_DIR, "backend", "public", "hub-icon.png")
HUB_ICO_PATH = os.path.join(ROOT_DIR, "backend", "public", "favicon.ico")

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
_RETAINED_ICONS = []


def is_port_listening(port: int, host: str = "127.0.0.1", timeout: float = 0.25) -> bool:
    for target in (host, "::1") if host in ("localhost", "127.0.0.1") else (host,):
        try:
            with socket.create_connection((target, port), timeout=timeout):
                return True
        except Exception:
            pass
    return False


def is_http_ready(url: str, timeout: float = 0.8) -> bool:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "AegisSystemManager"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 500
    except Exception:
        return False


def wait_for_http(url: str, timeout: float = 35.0, stop_ev: threading.Event | None = None) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if stop_ev and stop_ev.is_set():
            return False
        if is_http_ready(url, timeout=0.9):
            return True
        time.sleep(0.4)
    return False


def kill_process_tree(proc: subprocess.Popen | None):
    if proc is None or proc.poll() is not None:
        return
    try:
        if sys.platform == "win32":
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
                timeout=6,
            )
        else:
            proc.terminate()
            proc.wait(timeout=4)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


# ─────────────────────────────────────────────────────────────────────────────
# Service Orchestrator
# ─────────────────────────────────────────────────────────────────────────────
class SystemOrchestrator:
    def __init__(self, echo_stdout: bool = False):
        self.echo_stdout = echo_stdout
        self.stop_event = threading.Event()
        self._lock = threading.Lock()
        self._logs = deque(maxlen=1500)
        self._next_log_id = 1
        self._procs: dict[str, subprocess.Popen | None] = {
            "backend": None,
            "frontend": None,
            "agent": None,
            "soc_gui": None,
            "redteam_gui": None,
        }
        self._starting: dict[str, bool] = {
            "backend": False,
            "frontend": False,
            "agent": False,
            "redteam_gui": False,
        }
        self.log("SYSTEM", "AegisCampus IDS System Manager initialized.")

    def log(self, source: str, msg: str, is_err: bool = False):
        ts = datetime.now().strftime("%H:%M:%S")
        line = str(msg).rstrip()
        if not line:
            return
        with self._lock:
            entry = {
                "id": self._next_log_id,
                "ts": ts,
                "source": source,
                "msg": line,
                "is_err": bool(is_err),
            }
            self._next_log_id += 1
            self._logs.append(entry)
        if self.echo_stdout:
            print(f"[{ts}] [{source}] {line}", flush=True)

    def get_logs(self, since_id: int = 0):
        with self._lock:
            return [e for e in self._logs if e["id"] > since_id]

    def clear_logs(self):
        with self._lock:
            self._logs.clear()
        self.log("SYSTEM", "Service logs cleared.")

    def _spawn(self, key: str, source: str, cmd: list[str], cwd: str) -> subprocess.Popen:
        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            creationflags=CREATE_NO_WINDOW,
        )
        with self._lock:
            self._procs[key] = proc

        def _pump():
            try:
                assert proc.stdout is not None
                for raw_line in iter(proc.stdout.readline, ""):
                    text = raw_line.rstrip()
                    if text:
                        low = text.lower()
                        err_flag = ("error" in low or "traceback" in low or "exception" in low) and "0 errors" not in low
                        self.log(source, text, is_err=err_flag)
                proc.wait()
                if not self.stop_event.is_set():
                    self.log("SYSTEM", f"{key} exited with code {proc.returncode}.", is_err=(proc.returncode not in (0, None)))
            except Exception as ex:
                if not self.stop_event.is_set():
                    self.log("SYSTEM", f"{key} stream error: {ex}", is_err=True)

        threading.Thread(target=_pump, daemon=True).start()
        return proc

    def start_backend(self):
        if is_port_listening(3001):
            self.log("BACKEND", "Backend Hub already listening on port 3001.")
            return True
        self._starting["backend"] = True
        self.log("SYSTEM", "Starting Backend API Hub on port 3001...")
        self._spawn("backend", "BACKEND", ["node", "server.js"], os.path.join(ROOT_DIR, "backend"))
        ok = wait_for_http("http://127.0.0.1:3001/api/health", timeout=15.0, stop_ev=self.stop_event)
        self._starting["backend"] = False
        self.log("SYSTEM", "Backend API Hub online (:3001)." if ok else "Backend startup timed out.", is_err=not ok)
        return ok

    def start_frontend(self):
        if is_port_listening(3000):
            self.log("FRONTEND", "SOC Frontend already listening on port 3000.")
            return True
        self._starting["frontend"] = True
        self.log("SYSTEM", "Starting Next.js SOC Console on port 3000...")
        npm_cmd = "npm.cmd" if sys.platform == "win32" else "npm"
        self._spawn("frontend", "FRONTEND", [npm_cmd, "run", "dev"], os.path.join(ROOT_DIR, "frontend"))
        ok = wait_for_http("http://localhost:3000", timeout=35.0, stop_ev=self.stop_event)
        self._starting["frontend"] = False
        self.log("SYSTEM", "SOC Console Frontend online (:3000)." if ok else "Frontend startup timed out.", is_err=not ok)
        return ok

    def start_agent(self):
        if is_port_listening(55140):
            self.log("AGENT", "Edge Agent Sensor Bridge already listening on 127.0.0.1:55140.")
            return True
        self._starting["agent"] = True
        self.log("SYSTEM", "Starting Edge Sniffer Agent (Single-System Mode)...")
        self._spawn("agent", "AGENT", [sys.executable, "-u", "agent.py", "--single-system"], os.path.join(ROOT_DIR, "edge-agent"))
        ok = False
        for _ in range(20):
            if self.stop_event.is_set():
                break
            if is_port_listening(55140):
                ok = True
                break
            time.sleep(0.3)
        self._starting["agent"] = False
        self.log("SYSTEM", "Edge Agent Bridge ready (127.0.0.1:55140)." if ok else "Edge Agent bridge did not bind.", is_err=not ok)
        return ok

    def launch_soc_gui(self):
        with self._lock:
            existing = self._procs.get("soc_gui")
        if existing is not None and existing.poll() is None:
            self.log("GUI", "SOC Console GUI window is already open.")
            return
        self.log("GUI", "Opening SOC Console Desktop GUI (:3000)...")
        self._spawn("soc_gui", "GUI", [sys.executable, "soc_gui.py", "--wait-only"], os.path.join(ROOT_DIR, "frontend"))

    def launch_redteam_gui(self):
        with self._lock:
            existing = self._procs.get("redteam_gui")
        if existing is not None and existing.poll() is None:
            self.log("GUI", "Red Team Console GUI window is already open.")
            return
        self._starting["redteam_gui"] = True
        self.log("GUI", "Launching Red Team Console Desktop GUI (:3002)...")
        self._spawn("redteam_gui", "GUI", [sys.executable, "attacker_gui.py"], os.path.join(ROOT_DIR, "red-team"))
        for _ in range(20):
            if self.stop_event.is_set():
                break
            if is_port_listening(3002):
                break
            time.sleep(0.3)
        self._starting["redteam_gui"] = False

    def start_all_async(self, auto_guis: bool = True):
        def _boot():
            self.start_backend()
            if self.stop_event.is_set():
                return
            t_fe = threading.Thread(target=self.start_frontend, daemon=True)
            t_ag = threading.Thread(target=self.start_agent, daemon=True)
            t_fe.start()
            t_ag.start()
            t_fe.join()
            t_ag.join()
            if auto_guis and not self.stop_event.is_set():
                self.launch_soc_gui()
                self.launch_redteam_gui()
        threading.Thread(target=_boot, daemon=True).start()

    def handle_service_action(self, svc_id: str, action: str):
        def _run():
            if action == "launch_gui":
                if svc_id == "frontend":
                    self.launch_soc_gui()
                elif svc_id == "redteam_gui":
                    self.launch_redteam_gui()
                return

            if action == "restart":
                with self._lock:
                    proc = self._procs.get(svc_id)
                    self._procs[svc_id] = None
                if proc is not None:
                    self.log("SYSTEM", f"Restarting {svc_id}...")
                    kill_process_tree(proc)
                    time.sleep(0.4)
                if svc_id == "backend":
                    self.start_backend()
                elif svc_id == "frontend":
                    self.start_frontend()
                elif svc_id == "agent":
                    self.start_agent()
                elif svc_id == "redteam_gui":
                    self.launch_redteam_gui()
        threading.Thread(target=_run, daemon=True).start()

    def get_services_status(self):
        b_up = is_port_listening(3001)
        f_up = is_port_listening(3000)
        a_up = is_port_listening(55140)
        r_up = is_port_listening(3002)
        with self._lock:
            p_b = self._procs["backend"]
            p_f = self._procs["frontend"]
            p_a = self._procs["agent"]
            p_r = self._procs["redteam_gui"]
            return [
                {
                    "id": "backend",
                    "label": "Backend API Hub",
                    "detail": f"Port 3001 | PID {p_b.pid}" if (p_b and p_b.poll() is None) else "Port 3001 | Standalone Hub",
                    "online": b_up,
                    "starting": self._starting["backend"],
                    "external": b_up and (p_b is None or p_b.poll() is not None),
                    "open_gui": False,
                    "browser_url": "http://localhost:3001",
                },
                {
                    "id": "frontend",
                    "label": "SOC Console UI",
                    "detail": f"Port 3000 | PID {p_f.pid}" if (p_f and p_f.poll() is None) else "Port 3000 | Next.js Dashboard",
                    "online": f_up,
                    "starting": self._starting["frontend"],
                    "external": f_up and (p_f is None or p_f.poll() is not None),
                    "open_gui": True,
                    "browser_url": "http://localhost:3000",
                },
                {
                    "id": "agent",
                    "label": "Edge Sniffer Agent",
                    "detail": f"Bridge 55140 | PID {p_a.pid}" if (p_a and p_a.poll() is None) else "Bridge 127.0.0.1:55140",
                    "online": a_up,
                    "starting": self._starting["agent"],
                    "external": a_up and (p_a is None or p_a.poll() is not None),
                    "open_gui": False,
                    "browser_url": None,
                },
                {
                    "id": "redteam_gui",
                    "label": "Red Team Console",
                    "detail": f"Port 3002 | PID {p_r.pid}" if (p_r and p_r.poll() is None) else "Port 3002 | Attack Simulator",
                    "online": r_up,
                    "starting": self._starting["redteam_gui"],
                    "external": r_up and (p_r is None or p_r.poll() is not None),
                    "open_gui": True,
                    "browser_url": "http://127.0.0.1:3002",
                },
            ]

    def stop_all(self):
        self.stop_event.set()
        self.log("SYSTEM", "Stopping all managed AegisCampus IDS processes...")
        with self._lock:
            procs = list(self._procs.items())
            for k in self._procs:
                self._procs[k] = None
        for _name, p in procs:
            kill_process_tree(p)


# ─────────────────────────────────────────────────────────────────────────────
# Local Control Center HTTP Server & Native Desktop Window
# ─────────────────────────────────────────────────────────────────────────────
class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = (sys.platform != "win32")


def create_launcher_server(orch: SystemOrchestrator, shutdown_event: threading.Event):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def _send_json(self, obj: dict, status: int = 200):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path in ("/", "/index.html"):
                with open(LAUNCHER_HTML_PATH, "rb") as f:
                    data = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

            if parsed.path in ("/hub-icon.svg", "/hub-icon.png", "/favicon.ico"):
                assets = {
                    "/hub-icon.svg": (HUB_SVG_PATH, "image/svg+xml"),
                    "/hub-icon.png": (HUB_PNG_PATH, "image/png"),
                    "/favicon.ico": (HUB_ICO_PATH, "image/x-icon"),
                }
                fp, mime = assets[parsed.path]
                if not os.path.isfile(fp):
                    self._send_json({"error": "missing"}, 404)
                    return
                with open(fp, "rb") as f:
                    data = f.read()
                self.send_response(200)
                self.send_header("Content-Type", mime)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

            if parsed.path == "/api/poll":
                qs = urllib.parse.parse_qs(parsed.query)
                since = int((qs.get("since") or ["0"])[0])
                self._send_json({
                    "services": orch.get_services_status(),
                    "logs": orch.get_logs(since),
                })
                return

            self._send_json({"error": "Not found"}, 404)

        def do_POST(self):
            parsed = urllib.parse.urlparse(self.path)
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}

            if parsed.path == "/api/service":
                orch.handle_service_action(body.get("id", ""), body.get("action", ""))
                self._send_json({"ok": True})
                return

            if parsed.path == "/api/logs/clear":
                orch.clear_logs()
                self._send_json({"ok": True})
                return

            if parsed.path == "/api/shutdown":
                shutdown_event.set()
                self._send_json({"ok": True})
                return

            self._send_json({"error": "Not found"}, 404)

    return ThreadingHTTPServer(("127.0.0.1", 0), Handler)


def apply_win32_style(ico_path: str, win_ref):
    if sys.platform != "win32" or not os.path.isfile(ico_path):
        return

    def worker():
        u32 = ctypes.windll.user32
        u32.LoadImageW.restype = ctypes.c_void_p
        u32.LoadImageW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
        u32.SendMessageW.restype = ctypes.c_ssize_t
        u32.SendMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_void_p]
        u32.SetClassLongPtrW.restype = ctypes.c_void_p
        u32.SetClassLongPtrW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]

        sm_px = max(16, u32.GetSystemMetrics(49))
        lg_px = max(32, u32.GetSystemMetrics(11))
        h_sm = u32.LoadImageW(None, ico_path, 1, sm_px, sm_px, 0x10)
        h_lg = u32.LoadImageW(None, ico_path, 1, lg_px, lg_px, 0x10)
        _RETAINED_ICONS.extend([h for h in (h_sm, h_lg) if h])

        for _ in range(30):
            try:
                native = getattr(win_ref, "native", None)
                if native is not None:
                    hwnd = int(native.Handle.ToInt64())
                    if hwnd:
                        if h_sm:
                            u32.SetClassLongPtrW(hwnd, -34, h_sm)
                            u32.SendMessageW(hwnd, 0x0080, 0, h_sm)
                        if h_lg:
                            u32.SetClassLongPtrW(hwnd, -14, h_lg)
                            u32.SendMessageW(hwnd, 0x0080, 1, h_lg)
                        try:
                            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                                ctypes.c_void_p(hwnd), 20, ctypes.byref(ctypes.c_int(1)), 4
                            )
                        except Exception:
                            pass
                        return
            except Exception:
                pass
            time.sleep(0.15)

    threading.Thread(target=worker, daemon=True).start()


def main():
    parser = argparse.ArgumentParser(description="AegisCampus IDS Unified System Manager")
    parser.add_argument("--console", action="store_true", help="Run in single terminal console mode without Control Center GUI")
    parser.add_argument("--no-auto-guis", action="store_true", help="Start background services without auto-opening SOC/RedTeam windows")
    args, _unknown = parser.parse_known_args()

    orch = SystemOrchestrator(echo_stdout=args.console)
    shutdown_event = threading.Event()

    if args.console:
        orch.start_all_async(auto_guis=not args.no_auto_guis)
        try:
            while not shutdown_event.is_set():
                time.sleep(0.4)
        except KeyboardInterrupt:
            pass
        finally:
            orch.stop_all()
        return

    server = create_launcher_server(orch, shutdown_event)
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    orch.start_all_async(auto_guis=not args.no_auto_guis)

    try:
        webview = importlib.import_module("webview")
        if sys.platform == "win32":
            try:
                ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("AegisCampus.IDS.ControlCenter")
                ctypes.windll.shcore.SetProcessDpiAwareness(2)
            except Exception:
                pass

        win_holder = [None]
        confirmed = [False]

        class Api:
            def confirm_exit(self):
                confirmed[0] = True
                shutdown_event.set()
                if win_holder[0] is not None:
                    try:
                        win_holder[0].destroy()
                    except Exception:
                        pass

        win = webview.create_window(
            "AEGIS // SYSTEM MANAGER",
            url=url,
            js_api=Api(),
            width=780,
            height=580,
            min_size=(540, 440),
            background_color="#09090b",
            text_select=True,
        )
        win_holder[0] = win

        def on_closing():
            if confirmed[0] or shutdown_event.is_set():
                return True
            threading.Thread(
                target=lambda: win.evaluate_js("window.__aegisRequestExit && window.__aegisRequestExit()"),
                daemon=True,
            ).start()
            return False

        def on_ready():
            apply_win32_style(HUB_ICO_PATH, win)

        win.events.closing += on_closing
        win.events.shown += on_ready
        webview.start(on_ready, gui="edgechromium", icon=HUB_ICO_PATH if os.path.isfile(HUB_ICO_PATH) else None)
    except Exception:
        # Fallback to browser if pywebview unavailable
        webbrowser.open(url)
        try:
            while not shutdown_event.is_set():
                time.sleep(0.3)
        except KeyboardInterrupt:
            pass
    finally:
        orch.stop_all()
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
