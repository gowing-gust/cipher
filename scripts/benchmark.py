#!/usr/bin/env python3
"""Measure CIPHER's real encryption performance on this machine.

    python scripts/benchmark.py            # default sizes
    python scripts/benchmark.py --quick    # smaller files, fewer repeats
    python scripts/benchmark.py --json     # machine-readable output

Everything is timed through the same engine functions the application uses.
Files are written to a temporary folder on disk (so disk speed is included)
and deleted afterwards. Results vary with CPU, disk and system load.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cryptography  # noqa: E402

from backend.core import engine as ce  # noqa: E402

PASSWORD = ce.PasswordSecret("benchmark password 0123")  # noqa: S106 - throwaway benchmark value


def timed(fn, repeats: int) -> float:
    """Median wall-clock seconds over `repeats` runs."""
    samples = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - t0)
    return statistics.median(samples)


def bench_kdf(repeats: int) -> list[dict]:
    rows = []
    for it in (210_000, 600_000, 1_000_000):
        kdf = ce.PasswordKdf.pbkdf2(it)
        s = timed(lambda kdf=kdf: ce.encrypt_bytes(b"x", PASSWORD, content=ce.CONTENT_TEXT, password_kdf=kdf), repeats)
        rows.append({"test": f"Password text encrypt, PBKDF2 {it:,} iterations", "seconds": s})
    for mib, passes in ((19, 2), (64, 3), (256, 3)):
        kdf = ce.PasswordKdf(ce.KDF_ARGON2ID, passes, mib * 1024, ce.ARGON2_DEFAULT_LANES)
        s = timed(lambda kdf=kdf: ce.encrypt_bytes(b"x", PASSWORD, content=ce.CONTENT_TEXT, password_kdf=kdf), repeats)
        rows.append({"test": f"Password text encrypt, Argon2id {mib} MiB, {passes} passes, 4 lanes", "seconds": s})
    return rows


def bench_text(repeats: int) -> list[dict]:
    key = ce.KeySecret(ce.generate_key())
    rows = []
    for size in (1024, 1024 * 1024):
        text = "a" * size
        tok = ce.encrypt_text(text, key)
        enc = timed(lambda text=text: ce.encrypt_text(text, key), repeats)
        dec = timed(lambda tok=tok: ce.decrypt_text(tok, key), repeats)
        label = f"{size // 1024} KiB" if size < 1024 * 1024 else f"{size // (1024 * 1024)} MiB"
        rows.append({"test": f"Raw-key text encrypt, {label}", "seconds": enc})
        rows.append({"test": f"Raw-key text decrypt, {label}", "seconds": dec})
    tok = ce.encrypt_text("hello", PASSWORD)
    rows.append({"test": "Password text decrypt (Argon2id default), 5 bytes",
                 "seconds": timed(lambda: ce.decrypt_text(tok, PASSWORD), repeats)})
    return rows


def bench_files(sizes_mib: list[int], repeats: int) -> list[dict]:
    key = ce.KeySecret(ce.generate_key())
    rows = []
    with tempfile.TemporaryDirectory(prefix="cipher-bench-") as tmp:
        d = Path(tmp)
        for mib in sizes_mib:
            src, enc, out = d / "plain.bin", d / "plain.bin.cipher", d / "restored.bin"
            with open(src, "wb") as f:
                for _ in range(mib):
                    f.write(os.urandom(1024 * 1024))

            def do_enc(src=src, enc=enc):
                with open(src, "rb") as s, open(enc, "wb") as o:
                    ce.encrypt_stream(s, o, key, metadata={"name": "plain.bin"})

            def do_dec(enc=enc, out=out):
                with open(enc, "rb") as s, open(out, "wb") as o:
                    ce.decrypt_stream(s, o, key)

            def do_verify(enc=enc):
                with open(enc, "rb") as s:
                    ce.verify_stream(s, key)

            for name, fn in (("encrypt", do_enc), ("decrypt", do_dec), ("verify", do_verify)):
                secs = timed(fn, repeats)
                rows.append({"test": f"File {name}, {mib} MiB (1 MiB chunks)", "seconds": secs,
                             "mib_per_s": mib / secs})
            overhead = enc.stat().st_size - src.stat().st_size
            rows.append({"test": f"Size overhead for {mib} MiB file", "bytes": overhead})
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    repeats = 1 if a.quick else 3
    sizes = [16] if a.quick else [64, 512]
    env = {"python": platform.python_version(), "cryptography": cryptography.__version__,
           "platform": platform.platform(), "machine": platform.machine(), "cpus": os.cpu_count(),
           "openssl": __import__("cryptography.hazmat.backends.openssl", fromlist=["backend"])
           .backend.openssl_version_text()}
    rows = bench_kdf(repeats) + bench_text(repeats) + bench_files(sizes, repeats)
    if a.json:
        print(json.dumps({"environment": env, "results": rows}, indent=2))
        return 0
    print("Environment: " + ", ".join(f"{k}={v}" for k, v in env.items()))
    print(f"Median of {repeats} run(s)\n")
    for r in rows:
        if "bytes" in r:
            print(f"  {r['test']:<55} {r['bytes']:>10,} bytes")
        elif "mib_per_s" in r:
            print(f"  {r['test']:<55} {r['seconds']:>8.3f} s  {r['mib_per_s']:>7.1f} MiB/s")
        else:
            print(f"  {r['test']:<55} {r['seconds'] * 1000:>8.1f} ms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
