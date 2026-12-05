"""Command-line launcher: checks the environment, then serves the API and UI on 127.0.0.1 only."""

from __future__ import annotations

import argparse
import importlib.util
import os
import secrets
import socket
import sys
import threading
import webbrowser
from pathlib import Path

from .platform_integration import fatal, macos_bundle, resource_root

MIN_PYTHON = (3, 11)
REQUIRED_MODULES = {"fastapi": "fastapi", "uvicorn": "uvicorn", "cryptography": "cryptography",
                    "multipart": "python-multipart", "pydantic": "pydantic"}


def check_environment() -> list[str]:
    """Return human-readable problems that would prevent CIPHER from starting."""
    problems = []
    if sys.version_info < MIN_PYTHON:
        problems.append(f"CIPHER needs Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]} or newer "
                        f"(this is {sys.version.split()[0]}).")
    missing = [pkg for mod, pkg in REQUIRED_MODULES.items() if importlib.util.find_spec(mod) is None]
    if missing:
        problems.append("Missing required packages: " + ", ".join(missing) + ".\n"
                        "  Run the setup script (setup.sh or setup.bat), or: "
                        "python -m pip install -r requirements.lock")
    return problems


def port_available(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="cipher", description="CIPHER local encryption application")
    ap.add_argument("--port", type=int, help="local port (default 8765)")
    ap.add_argument("--data-dir", help="folder for settings, the key store and output files")
    ap.add_argument("--config", help="path to a cipher.toml configuration file")
    ap.add_argument("--no-browser", action="store_true", help="do not open a browser window")
    ap.add_argument("--dev", action="store_true",
                    help="developer mode: verbose logging, no session token, auto-reload on code changes")
    ap.add_argument("--allow-root", action="store_true", help="permit running as root (not recommended)")
    ap.add_argument("--check", action="store_true", help="check the installation and exit")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    # A windowed bundle may start without usable standard streams.
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w")  # noqa: SIM115
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w")  # noqa: SIM115
    args = parse_args(argv)
    problems = check_environment()
    if problems:
        fatal("CIPHER cannot start:\n  " + "\n  ".join(problems))
        return 2
    if hasattr(os, "geteuid") and os.geteuid() == 0 and not args.allow_root:
        fatal("CIPHER refuses to run as root/administrator. Run it as your normal user account.")
        return 2
    os.umask(0o077)  # every file CIPHER creates is private to the current user

    import uvicorn

    from . import __version__
    from .api.app import create_app
    from .config import ConfigError, load_config
    from .core import engine as ce
    from .logging_setup import setup_logging

    try:
        cfg = load_config(Path(args.config) if args.config else None,
                          {"port": args.port, "data_dir": args.data_dir,
                           "log_level": "debug" if args.dev else None,
                           "open_browser": False if args.no_browser else None})
    except ConfigError as e:
        fatal(f"CIPHER configuration error: {e}")
        return 2

    if args.check:
        st = ce.self_test()
        print(f"CIPHER {__version__}: Python {sys.version.split()[0]}, data directory {cfg.data_dir}")
        print("Cryptographic self-test:", "PASSED" if st["passed"] else f"FAILED {st['checks']}")
        print(f"Port {cfg.port}:", "available" if port_available(cfg.port) else "IN USE")
        return 0 if st["passed"] else 1

    if not port_available(cfg.port):
        if macos_bundle():
            fatal(f"CIPHER is already running (port {cfg.port} is in use). Use the CIPHER tab in your browser, "
                  "or click Open CIPHER. To stop it, use Quit CIPHER in the sidebar.",
                  url=f"http://127.0.0.1:{cfg.port}/")
        else:
            print(f"Port {cfg.port} is already in use. CIPHER may already be running, or choose another port:\n"
                  f"  start script --port {cfg.port + 1}", file=sys.stderr)
        return 3

    log_file = setup_logging(cfg.log_level, cfg.data_dir, cfg.log_to_file)
    root = resource_root()

    if args.dev:
        # Reload mode needs an import string; the session token is disabled so the page survives reloads.
        os.environ["CIPHER_DATA_DIR"] = str(cfg.data_dir)
        print(f"CIPHER {__version__} DEVELOPER MODE (no session token, auto-reload): http://127.0.0.1:{cfg.port}/")
        uvicorn.run("backend.launcher:dev_app", factory=True, host="127.0.0.1", port=cfg.port, reload=True,
                    reload_dirs=[str(root / "backend"), str(root / "frontend")], log_level="info")
        return 0

    token = secrets.token_urlsafe(32) if cfg.require_session_token else None
    app = create_app(frontend_dir=root / "frontend", access_token=token, config=cfg, log_file=log_file)
    url = f"http://127.0.0.1:{cfg.port}/" + (f"?token={token}" if token else "")
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=cfg.port, log_level="warning",
                                           access_log=False))
    app.state.ctx.server = server
    print(f"CIPHER {__version__} is running on this computer only (press Ctrl+C to stop).", flush=True)
    print(f"Open this link in your browser:\n\n    {url}\n", flush=True)
    if not app.state.ctx.selftest["passed"]:
        print("WARNING: the cryptographic self-test failed. Do not use CIPHER on this system.", flush=True)
        if macos_bundle():
            threading.Thread(target=fatal, daemon=True, args=(
                "WARNING: the cryptographic self-test failed. Do not use CIPHER on this system.",)).start()
    if cfg.open_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    server.run()
    return 0


def dev_app():  # pragma: no cover - only used by uvicorn --reload
    from .api.app import create_app
    from .config import load_config
    from .logging_setup import setup_logging
    cfg = load_config()
    log_file = setup_logging("debug", cfg.data_dir, cfg.log_to_file)
    return create_app(frontend_dir=resource_root() / "frontend", access_token=None, config=cfg, log_file=log_file)
