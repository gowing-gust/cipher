#!/usr/bin/env python3
"""Launch CIPHER: starts the local API + web interface on 127.0.0.1 only."""
import argparse
import logging
import os
import secrets
import sys
import threading
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main():
    ap = argparse.ArgumentParser(description="CIPHER local encryption application")
    ap.add_argument("--port", type=int, default=8765, help="local port (default 8765)")
    ap.add_argument("--data-dir", default=os.environ.get("CIPHER_DATA_DIR", str(ROOT / "data")),
                    help="directory for settings, key store and output files")
    ap.add_argument("--no-browser", action="store_true", help="do not open a browser window")
    ap.add_argument("--allow-root", action="store_true", help="permit running as root (not recommended)")
    args = ap.parse_args()

    if hasattr(os, "geteuid") and os.geteuid() == 0 and not args.allow_root:
        sys.exit("CIPHER refuses to run as root. Run it as an ordinary user (or pass --allow-root).")
    os.umask(0o077)  # every file we create is private to the current user

    import uvicorn
    from backend.api import create_app

    # Random per-launch access token: only someone who sees this terminal can
    # open the UI, so other local OS accounts cannot use the loopback API.
    token = secrets.token_urlsafe(32)
    app = create_app(args.data_dir, ROOT / "frontend", access_token=token)
    url = f"http://127.0.0.1:{args.port}/?token={token}"
    print("CIPHER is running locally (press Ctrl+C to stop).", flush=True)
    print(f"Open this link in your browser:\n\n    {url}\n", flush=True)
    if not args.no_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    # Host is fixed to the loopback interface: the API is never reachable from the network.
    # Access logging is disabled; requests never carry secrets in URLs anyway.
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning", access_log=False)


if __name__ == "__main__":
    logging.basicConfig(level=logging.WARNING)
    main()
