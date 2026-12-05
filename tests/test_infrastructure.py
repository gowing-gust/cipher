"""Unit tests for file safety helpers, configuration, logging redaction and the launcher."""
import errno
import logging
import os
import sys

import pytest

from backend import config as cfgmod
from backend.core import fileops
from backend.logging_setup import RedactingFilter, redact, setup_logging

# ---------------- fileops ---------------------------------------------------- #


def _part(tmp_path, data=b"result"):
    path, fd = fileops.new_part_file(tmp_path)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return path


def test_publish_exclusive_never_overwrites(tmp_path):
    (tmp_path / "a.txt").write_bytes(b"keep")
    final = fileops.publish_exclusive(_part(tmp_path), tmp_path, "a.txt")
    assert final.name == "a (1).txt" and final.read_bytes() == b"result"
    assert (tmp_path / "a.txt").read_bytes() == b"keep"
    assert not any(p.name.startswith(fileops.PART_PREFIX) for p in tmp_path.iterdir())


def test_publish_fallback_without_hardlinks(tmp_path, monkeypatch):
    def no_link(*_a):
        raise OSError(errno.EPERM, "Operation not permitted")
    monkeypatch.setattr(fileops.os, "link", no_link)
    (tmp_path / "b.bin").write_bytes(b"keep")
    final = fileops.publish_exclusive(_part(tmp_path), tmp_path, "b.bin")
    assert final.name == "b (1).bin" and final.read_bytes() == b"result"
    assert (tmp_path / "b.bin").read_bytes() == b"keep"


def test_publish_names_without_extension(tmp_path):
    (tmp_path / "README").write_bytes(b"x")
    assert fileops.publish_exclusive(_part(tmp_path), tmp_path, "README").name == "README (1)"


@pytest.mark.parametrize("raw,expected", [
    ("../../etc/passwd", "passwd"), ("a/b\\c.txt", "c.txt"), ("", "file"), ("...", "file"),
    ("x\x00y.txt", "x_y.txt"), ("NUL", "_NUL"), ("com1.log", "_com1.log"), ("e\u0301.txt", "\u00e9.txt"),
])
def test_safe_filename(raw, expected):
    assert fileops.safe_filename(raw) == expected


def test_safe_filename_length_limit():
    assert len(fileops.safe_filename("a" * 500 + ".pdf")) <= fileops.MAX_NAME
    assert fileops.safe_filename("a" * 500 + ".pdf").endswith(".pdf")


@pytest.mark.parametrize("name,expected", [
    ("x.pdf.cipher", "x.pdf"), ("x.CIPHER", "x"), ("x.bin", "x.bin.decrypted"), (".cipher", "cipher.decrypted"),
])
def test_decrypted_name(name, expected):
    assert fileops.decrypted_name(name) == expected


@pytest.mark.parametrize("err,code", [
    (errno.ENOSPC, "insufficient_storage"), (errno.EACCES, "permission_denied"), (errno.EROFS, "permission_denied"),
    (errno.ENOENT, "not_found"), (errno.ENAMETOOLONG, "invalid_filename"), (errno.EIO, "io_error"),
])
def test_translate_os_error(err, code):
    assert fileops.translate_os_error(OSError(err, "x")).code == code


def test_check_free_space(tmp_path, monkeypatch):
    class Usage:
        free = 100 * 1024 * 1024
    monkeypatch.setattr(fileops.shutil, "disk_usage", lambda _p: Usage())
    fileops.check_free_space(tmp_path, 10 * 1024 * 1024)
    with pytest.raises(fileops.InsufficientSpaceError, match="Not enough free disk space"):
        fileops.check_free_space(tmp_path, 90 * 1024 * 1024)


def test_atomic_write_is_private(tmp_path):
    p = tmp_path / "state" / "s.json"
    fileops.atomic_write(p, b"{}")
    assert p.read_bytes() == b"{}"
    if sys.platform != "win32":  # see conftest.posix_permissions
        assert (p.stat().st_mode & 0o077) == 0
    assert [x.name for x in p.parent.iterdir()] == ["s.json"]


def test_remove_stale_parts(tmp_path):
    _part(tmp_path)
    (tmp_path / "user-file.txt").write_text("keep")
    assert fileops.remove_stale_parts(tmp_path) == 1
    assert [p.name for p in tmp_path.iterdir()] == ["user-file.txt"]


# ---------------- configuration ---------------------------------------------- #

def test_config_defaults():
    c = cfgmod.load_config(cfgmod.PROJECT_ROOT / "does-not-exist.toml", environ={})
    assert c.port == 8765 and c.require_session_token and c.max_upload_bytes == 16 * 1024 ** 3


def test_config_file_env_and_overrides(tmp_path):
    f = tmp_path / "cipher.toml"
    f.write_text('[server]\nport = 9000\nopen_browser = false\n[limits]\nmax_upload_mib = 10\n'
                 '[storage]\ndata_dir = "mydata"\n[logging]\nlevel = "warning"\n')
    c = cfgmod.load_config(f, environ={})
    assert (c.port, c.open_browser, c.max_upload_mib, c.log_level) == (9000, False, 10, "warning")
    assert c.data_dir == cfgmod.PROJECT_ROOT / "mydata"
    c = cfgmod.load_config(f, environ={"CIPHER_PORT": "9100"})
    assert c.port == 9100
    assert cfgmod.load_config(f, {"port": 9200}, environ={"CIPHER_PORT": "9100"}).port == 9200


@pytest.mark.parametrize("text,match", [
    ("[server]\nport = 80\n", "port"),
    ("[server]\nport = 'abc'\n", "port"),
    ("[server]\nmystery = 1\n", "Unknown option"),
    ("[logging]\nlevel = 'loud'\n", "log_level"),
    ("[limits]\njob_workers = 0\n", "job_workers"),
    ("not toml = = =", "Could not read"),
    ("[server]\nopen_browser = 'yes'\n", "open_browser"),
])
def test_config_errors(tmp_path, text, match):
    f = tmp_path / "c.toml"
    f.write_text(text)
    with pytest.raises(cfgmod.ConfigError, match=match):
        cfgmod.load_config(f, environ={})


def test_example_config_is_valid():
    cfg = cfgmod.load_config(cfgmod.PROJECT_ROOT / "cipher.example.toml", environ={})
    assert cfg.port == 8765


# ---------------- logging ----------------------------------------------------- #

@pytest.mark.parametrize("secret", [
    "CIPHER1.AAAAbbbbCCCCddddEEEE", "a" * 64, "token=abcdef123", "password=hunter22",
    "Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4",
])
def test_redaction(secret):
    assert secret not in redact(f"value {secret} end")


def test_redaction_keeps_ordinary_text():
    assert redact("job encrypt password succeeded in 0.12s (5000 bytes)") == \
        "job encrypt password succeeded in 0.12s (5000 bytes)"


def test_log_file_written_and_redacted(tmp_path):
    path = setup_logging("info", tmp_path, True)
    logging.getLogger("cipher.test").info("leak %s", "f" * 64)
    for h in logging.getLogger("cipher").handlers:
        h.flush()
    text = path.read_text()
    assert "[redacted-hex]" in text and "f" * 64 not in text
    if sys.platform != "win32":  # see conftest.posix_permissions
        assert (path.parent.stat().st_mode & 0o077) == 0
    f = RedactingFilter()
    rec = logging.LogRecord("cipher", logging.INFO, __file__, 1, "key=%s", ("abc",), None)
    f.filter(rec)
    assert rec.getMessage() == "key=[redacted]"


# ---------------- launcher ---------------------------------------------------- #

def test_environment_check_passes_here():
    from backend.launcher import check_environment
    assert check_environment() == []


def test_environment_check_reports_missing_packages(monkeypatch):
    from backend import launcher
    real = launcher.importlib.util.find_spec
    monkeypatch.setattr(launcher.importlib.util, "find_spec", lambda m: None if m == "uvicorn" else real(m))
    problems = launcher.check_environment()
    assert any("uvicorn" in p and "setup" in p for p in problems)


def test_launcher_check_mode(capsys, tmp_path):
    from backend.launcher import main
    assert main(["--check", "--data-dir", str(tmp_path), "--port", "8799"]) == 0
    assert "self-test: PASSED" in capsys.readouterr().out


def test_launcher_rejects_bad_config(capsys, tmp_path):
    from backend.launcher import main
    f = tmp_path / "bad.toml"
    f.write_text("[server]\nport = 1\n")
    assert main(["--config", str(f), "--check"]) == 2
    assert "configuration error" in capsys.readouterr().err


def test_launcher_port_in_use(capsys, tmp_path):
    import socket

    from backend.launcher import main
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        port = s.getsockname()[1]
        if port < 1024:
            pytest.skip("ephemeral port below configurable range")
        assert main(["--port", str(port), "--data-dir", str(tmp_path), "--no-browser"]) == 3
    assert "already in use" in capsys.readouterr().err
