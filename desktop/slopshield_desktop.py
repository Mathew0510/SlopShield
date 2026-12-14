"""SlopShield Pro Desktop Application Launcher (.exe entrypoint)."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

if getattr(sys, "frozen", False):
    BASE_DIR = Path(sys._MEIPASS)  # type: ignore[attr-defined]
    BACKEND_DIR = BASE_DIR / "backend"
else:
    BASE_DIR = Path(__file__).resolve().parent.parent
    BACKEND_DIR = BASE_DIR / "backend"

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

os.environ["SLOPSHIELD_BASE_DIR"] = str(BASE_DIR)


def _find_free_port(preferred: int = 8000) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if s.connect_ex(("127.0.0.1", preferred)) != 0:
            return preferred
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for_server(url: str, timeout: float = 15.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/api/health", timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def main() -> None:
    import uvicorn
    from app.main import app

    port = _find_free_port(8000)
    url = f"http://127.0.0.1:{port}"

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    _wait_for_server(url)

    try:
        import webview  # type: ignore

        webview.create_window("SlopShield Pro — AI Supply-Chain Sentinel", url, width=1360, height=860)
        webview.start()
    except Exception:
        # Fallback to native Edge/Chrome App Mode window on Windows (no browser tabs)
        edge_paths = [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        ]
        launched = False
        for exe in edge_paths:
            if Path(exe).exists():
                proc = subprocess.Popen([exe, f"--app={url}", "--window-size=1360,860"])
                proc.wait()
                launched = True
                break
        if not launched:
            webbrowser.open(url)
            while thread.is_alive():
                time.sleep(1)

    server.should_exit = True


if __name__ == "__main__":
    main()
