"""End-to-end tests of the graphical interface in a real browser (headless Chromium).

They start a real CIPHER server (with session-token protection and the normal
Content-Security-Policy) on a free local port and drive every page.
Skipped automatically when Playwright or its Chromium build is not installed:

    pip install playwright && python -m playwright install chromium

Set CIPHER_SCREENSHOTS=1 to save screenshots to documentation/screenshots/.

Set CIPHER_E2E_EXECUTABLE=/path/to/CIPHER(.exe) to run the same tests against a packaged
build instead of the source tree: the executable is started with --no-browser on a free port
and a temporary --data-dir, and the session token is read from its console output.
"""
from __future__ import annotations

import json
import os
import re
import socket
import subprocess  # noqa: S404
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

playwright_sync = pytest.importorskip("playwright.sync_api")
import uvicorn  # noqa: E402

from backend.api.app import create_app  # noqa: E402
from backend.api.security import CLIENT_HEADER, SESSION_COOKIE  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
SHOTS = ROOT / "documentation" / "screenshots"
TOKEN = "e2e-session-token-0123456789abcdef"
PW = "correct horse battery staple"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


EXECUTABLE = os.environ.get("CIPHER_E2E_EXECUTABLE")
FAST_KDF = {"argon2_memory_mib": 19, "argon2_iterations": 1}  # fast but valid


def _api(server, method, path, body=None):
    req = urllib.request.Request(server["base"] + path.lstrip("/"), method=method,  # noqa: S310 - local test server
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Cookie": f"{SESSION_COOKIE}={server['token']}", CLIENT_HEADER.decode(): "1",
                                          "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310 - fixed 127.0.0.1 URL
        return json.loads(r.read())["data"]


def set_settings(server, patch):
    """Change settings through the real API (works for the source tree and a packaged build)."""
    _api(server, "PUT", "/api/v1/settings", patch)


def get_settings(server):
    return _api(server, "GET", "/api/v1/settings")


def _server_alive(server) -> bool:
    try:
        urllib.request.urlopen(server["base"], timeout=2).close()  # noqa: S310
        return True
    except urllib.error.HTTPError:
        return True  # answered (e.g. 401 without the session cookie)
    except (urllib.error.URLError, OSError):
        return False


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    data = tmp_path_factory.mktemp("e2e") / "data"
    if EXECUTABLE:
        yield from _packaged_server(data)
        return
    app = create_app(data, ROOT / "frontend", access_token=TOKEN)
    app.state.ctx.settings.update(FAST_KDF)
    port = _free_port()
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    app.state.ctx.server = srv
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield {"base": f"http://127.0.0.1:{port}/", "data": data, "token": TOKEN}
    srv.should_exit = True
    t.join(5)


def _packaged_server(data):
    port = _free_port()
    proc = subprocess.Popen([EXECUTABLE, "--no-browser", "--port", str(port), "--data-dir", str(data)],  # noqa: S603
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    token, lines = None, []
    deadline = time.time() + 90
    while time.time() < deadline and token is None:
        line = proc.stdout.readline()
        if not line:
            break
        lines.append(line)
        m = re.search(r"\?token=([A-Za-z0-9_-]+)", line)
        token = m.group(1) if m else None
    if token is None:
        proc.kill()
        pytest.fail("packaged CIPHER did not start:\n" + "".join(lines))
    threading.Thread(target=proc.stdout.read, daemon=True).start()  # keep the pipe drained
    srv = {"base": f"http://127.0.0.1:{port}/", "data": data, "token": token, "proc": proc}
    for _ in range(100):
        if _server_alive(srv):
            break
        time.sleep(0.1)
    set_settings(srv, FAST_KDF)
    yield srv
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()


@pytest.fixture(scope="module")
def browser():
    with playwright_sync.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as e:  # noqa: BLE001
            pytest.skip(f"Chromium is not available: {e}")
        yield b
        b.close()


class Page:
    """A browser tab logged into CIPHER, collecting script errors and CSP violations."""

    def __init__(self, browser, server, viewport=(1440, 900), bypass_csp=True):
        # Playwright's wait_for_function evaluates strings, which CIPHER's CSP forbids
        # (script-src 'self'); test_app_works_under_real_csp covers the real policy.
        self.ctx = browser.new_context(viewport={"width": viewport[0], "height": viewport[1]},
                                       accept_downloads=True, bypass_csp=bypass_csp)
        self.page = self.ctx.new_page()
        self.errors: list[str] = []
        self.page.on("pageerror", lambda e: self.errors.append(f"pageerror: {e}"))
        self.page.on("console", lambda m: self.errors.append(f"console: {m.text}") if m.type == "error" else None)
        self.base = server["base"]
        self.page.goto(self.base + f"?token={server['token']}")
        self.page.wait_for_selector("#sideStatus.ok")

    def go(self, route):
        self.page.goto(self.base + f"#/{route}")
        self.page.wait_for_function(f"location.hash === '#/{route}'")
        self.page.wait_for_selector("#main > *")

    def real_errors(self):
        """Script errors and CSP violations; HTTP error statuses are expected in failure tests."""
        return [e for e in self.errors if "favicon" not in e and not re.search(r"status of [45]\d\d", e)]

    def shot(self, name):
        if os.environ.get("CIPHER_SCREENSHOTS"):
            SHOTS.mkdir(parents=True, exist_ok=True)
            self.page.screenshot(path=str(SHOTS / f"{name}.png"), full_page=False)

    def close(self):
        self.ctx.close()


@pytest.fixture
def ui(browser, server):
    set_settings(server, {"onboarding_completed": True})
    p = Page(browser, server)
    yield p
    errors = p.real_errors()
    p.close()
    assert errors == [], errors


def cred(page, root, name):
    return page.locator(f"{root} [data-cred] input[id$='-{name}']")


# --------------------------------------------------------------------------- #

def test_requires_session_token(browser, server):
    ctx = browser.new_context()
    pg = ctx.new_page()
    r = pg.goto(server["base"])
    assert r.status == 401 and "one-time access token" in pg.content()
    ctx.close()


def test_onboarding_guided_first_encryption(browser, server):
    set_settings(server, {"onboarding_completed": False})
    p = Page(browser, server)
    pg = p.page
    dlg = pg.get_by_role("dialog")
    dlg.wait_for()
    assert "Welcome to CIPHER" in dlg.inner_text()
    p.shot("01_onboarding")
    for _ in range(3):
        dlg.get_by_role("button", name="Next").click()
    nxt = dlg.get_by_role("button", name="Next")
    assert nxt.is_disabled()  # lost-password acknowledgement is required
    dlg.locator("[data-ack]").check()
    nxt.click()
    dlg.locator("#ob-pw").fill(PW)
    dlg.get_by_role("button", name="Encrypt").click()
    dlg.get_by_text("Encrypted!").wait_for()
    assert dlg.locator("textarea[readonly]").input_value().startswith("CIPHER1.")
    dlg.get_by_role("button", name="Try a wrong password").click()
    dlg.get_by_text("Refused, as expected").wait_for()
    dlg.get_by_role("button", name="Now decrypt it").click()
    dlg.get_by_text("Decrypted and verified").wait_for()
    assert "My first secret message." in dlg.inner_text()
    p.shot("02_onboarding_guided")
    dlg.get_by_role("button", name="Next").click()
    dlg.get_by_role("button", name="Finish").click()
    dlg.wait_for(state="detached")
    assert get_settings(server)["onboarding_completed"] is True
    pg.reload()
    pg.wait_for_selector("#sideStatus.ok")
    assert pg.get_by_role("dialog").count() == 0
    assert p.real_errors() == []
    p.close()


ALL_ROUTES = ("text-encrypt", "text-decrypt", "file-encrypt", "file-decrypt", "reencrypt", "keys",
              "security-settings", "app-settings", "activity", "audit", "audit-findings", "audit-runs",
              "audit-frameworks", "audit-monitor", "about", "help", "dashboard")


@pytest.mark.parametrize("route,title", [
    ("dashboard", "Home"), ("text-encrypt", "Encrypt text"), ("text-decrypt", "Decrypt text"),
    ("file-encrypt", "Encrypt files"), ("file-decrypt", "Decrypt files"), ("reencrypt", "Re-encrypt a file"),
    ("keys", "Key management"), ("security-settings", "Security settings"), ("app-settings", "Application settings"),
    ("activity", "Activity history"), ("about", "About & documentation"), ("help", "Help & glossary"),
])
def test_navigation(ui, route, title):
    ui.go("dashboard")
    ui.page.locator(f'.nav a[data-route="{route}"]').click()
    ui.page.wait_for_function(f"document.querySelector('#pageTitle').textContent === {title!r}")
    assert ui.page.locator(f'.nav a[data-route="{route}"]').get_attribute("aria-current") == "page"
    assert ui.page.title() == f"{title} — CIPHER"


def test_app_works_under_real_csp(browser, server):
    """No bypass: every page renders and works with the production Content-Security-Policy."""
    set_settings(server, {"onboarding_completed": True})
    p = Page(browser, server, bypass_csp=False)
    pg = p.page
    r = pg.request.get(server["base"])
    assert "script-src 'self'" in r.headers["content-security-policy"]
    for route in ALL_ROUTES:
        pg.locator(f'.nav a[data-route="{route}"]').click()
        expect = pg.locator(f'.nav a[data-route="{route}"][aria-current="page"]')
        expect.wait_for()
        pg.locator("#main .card, #main .hero").first.wait_for()
    pg.locator('.nav a[data-route="text-encrypt"]').click()
    pg.fill("#te-input", "csp check")
    cred(pg, "#main", "pw").fill(PW)
    cred(pg, "#main", "pw2").fill(PW)
    pg.click("#te-go")
    pg.get_by_text("Text encrypted", exact=True).first.wait_for()
    assert p.real_errors() == []
    p.close()


def test_dashboard_status(ui):
    ui.go("dashboard")
    ui.page.get_by_text("Cryptographic self-test passed").wait_for()
    ui.page.get_by_text("Engine running").wait_for()
    ui.shot("03_dashboard")


def test_text_round_trip_and_failures(ui):
    pg = ui.page
    ui.go("text-encrypt")
    msg = "Meet at 7 — café ✓ 🔐"
    pg.fill("#te-input", msg)
    assert pg.locator("#te-count").inner_text() == f"{len(msg)} characters"
    cred(pg, "#main", "pw").fill(PW)
    cred(pg, "#main", "pw2").fill(PW + "!")
    pg.click("#te-go")
    pg.get_by_text("The two passwords do not match.").wait_for()
    assert pg.locator("#te-outwrap").is_hidden()
    cred(pg, "#main", "pw2").fill(PW)
    assert pg.locator("[data-strength]").get_attribute("data-level") in ("3", "4")
    pg.click("#te-go")
    pg.get_by_text("Text encrypted", exact=True).first.wait_for()
    token = pg.locator("#te-output").input_value()
    assert token.startswith("CIPHER1.") and msg not in token
    ui.shot("04_text_encrypt")

    ui.go("text-decrypt")
    pg.fill("#td-input", token)
    pg.get_by_text("Recognised CIPHER format v2").wait_for()
    cred(pg, "#main", "pw").fill("not the password")
    pg.click("#td-go")
    pg.get_by_text("Decryption failed: the data could not be verified").wait_for()
    assert pg.locator("#td-outwrap").is_hidden() and pg.locator("#td-output").input_value() == ""
    ui.shot("05_text_decrypt_wrong_password")
    cred(pg, "#main", "pw").fill(PW)
    pg.click("#td-go")
    pg.get_by_text("Decrypted and verified").wait_for()
    assert pg.locator("#td-output").input_value() == msg
    ui.shot("06_text_decrypt")

    # A modified token is refused and nothing is shown.
    body = token[len("CIPHER1."):]
    i = len(body) // 2
    tampered = "CIPHER1." + body[:i] + ("A" if body[i] != "A" else "B") + body[i + 1:]
    pg.fill("#td-input", tampered)
    pg.click("#td-go")
    pg.locator("#td-status .notice.danger").wait_for()
    assert pg.locator("#td-outwrap").is_hidden()
    pg.click("#td-clear")
    assert pg.locator("#td-input").input_value() == ""


def test_raw_one_time_key(ui):
    pg = ui.page
    ui.go("text-encrypt")
    pg.fill("#te-input", "raw key secret")
    pg.locator("#main [role=tab][data-value=raw]").click()
    pg.get_by_role("button", name="Generate a one-time key").click()
    pg.get_by_text("Copy this key now").wait_for()
    key = cred(pg, "#main", "raw").input_value()
    assert re.fullmatch(r"[0-9a-f]{64}", key)
    assert cred(pg, "#main", "raw").get_attribute("type") == "password"  # not displayed unless revealed
    pg.locator("#main [data-kid] .key-id").wait_for()
    pg.click("#te-go")
    pg.get_by_text("Text encrypted", exact=True).first.wait_for()
    token = pg.locator("#te-output").input_value()
    ui.go("text-decrypt")
    pg.fill("#td-input", token)
    pg.get_by_text("key-protected").wait_for()
    assert pg.locator("#main [role=tab][data-value=key]").get_attribute("aria-selected") == "true"
    pg.locator("#main [role=tab][data-value=raw]").click()
    cred(pg, "#main", "raw").fill(key)
    pg.click("#td-go")
    pg.get_by_text("Decrypted and verified").wait_for()
    assert pg.locator("#td-output").input_value() == "raw key secret"


def test_tabs_keyboard(ui):
    pg = ui.page
    ui.go("text-encrypt")
    pg.locator("#main [role=tab][data-value=password]").focus()
    pg.keyboard.press("ArrowRight")
    assert pg.locator("#main [role=tab][data-value=key]").get_attribute("aria-selected") == "true"
    assert pg.evaluate("document.activeElement.dataset.value") == "key"
    pg.keyboard.press("End")
    assert pg.locator("#main [role=tab][data-value=raw]").get_attribute("aria-selected") == "true"
    assert pg.locator("#main [role=tabpanel][data-panel=raw]").is_visible()


def _encrypt_file(ui, path: Path, destination="download"):
    pg = ui.page
    ui.go("file-encrypt")
    pg.set_input_files("[data-input]", str(path))
    pg.get_by_text("File ready").wait_for()
    cred(pg, "#main", "pw").fill(PW)
    cred(pg, "#main", "pw2").fill(PW)
    pg.locator(f'input[name="fj-dest"][value="{destination}"]').check()
    pg.get_by_role("button", name="Encrypt file").click()
    pg.get_by_text("File encrypted").first.wait_for(timeout=60000)


def test_file_round_trip_download(ui, tmp_path):
    pg = ui.page
    src = tmp_path / "rapport été.bin"
    data = os.urandom(3 * 1024 * 1024 + 17)
    src.write_bytes(data)
    _encrypt_file(ui, src)
    ui.shot("07_file_encrypt")
    with pg.expect_download() as dl:
        pg.get_by_role("button", name=re.compile("^Download ")).click()
    enc = tmp_path / dl.value.suggested_filename
    dl.value.save_as(enc)
    assert enc.name == "rapport été.bin.cipher" and enc.read_bytes()[:6] != data[:6]
    assert src.read_bytes() == data  # original untouched

    ui.go("file-decrypt")
    pg.set_input_files("[data-input]", str(enc))
    pg.get_by_text("Valid CIPHER format v2").wait_for()
    cred(pg, "#main", "pw").fill("wrong password!")
    pg.get_by_role("button", name="Decrypt file").click()
    pg.get_by_text("Decryption failed: the data could not be verified").wait_for(timeout=60000)
    assert pg.get_by_role("button", name=re.compile("^Download ")).count() == 0
    cred(pg, "#main", "pw").fill(PW)
    pg.get_by_role("button", name="Verify only").click()
    pg.get_by_text("The file is intact").wait_for(timeout=60000)
    pg.get_by_role("button", name="Decrypt file").click()
    pg.get_by_text("File decrypted and verified").wait_for(timeout=60000)
    ui.shot("08_file_decrypt")
    with pg.expect_download() as dl:
        pg.get_by_role("button", name=re.compile("^Download ")).click()
    out = tmp_path / "out.bin"
    dl.value.save_as(out)
    assert dl.value.suggested_filename == "rapport été.bin" and out.read_bytes() == data
    pg.get_by_role("button", name="Discard temporary copy").click()
    pg.get_by_text("Temporary copy deleted").wait_for()


def test_file_to_output_folder_never_overwrites(ui, server, tmp_path):
    src = tmp_path / "notes.txt"
    src.write_text("hello output folder")
    out = Path(get_settings(server)["effective_output_dir"])
    before = {p.name for p in out.iterdir()}
    _encrypt_file(ui, src, "folder")
    _encrypt_file(ui, src, "folder")
    new = {p.name for p in out.iterdir()} - before
    assert {"notes.txt.cipher", "notes.txt (1).cipher"} <= new
    ui.go("dashboard")
    ui.page.locator("[data-out] li[data-name=\"notes.txt (1).cipher\"]").wait_for()


def test_invalid_file_rejected_before_decryption(ui, tmp_path):
    pg = ui.page
    bad = tmp_path / "holiday.jpg"
    bad.write_bytes(b"\xff\xd8\xff\xe0 definitely not encrypted" * 10)
    ui.go("file-decrypt")
    pg.set_input_files("[data-input]", str(bad))
    pg.get_by_text("Not a CIPHER encrypted file").first.wait_for()
    assert pg.get_by_role("button", name="Decrypt file").is_disabled()
    assert pg.get_by_role("button", name="Verify only").is_disabled()


def test_key_manager_workflow(ui, tmp_path):
    pg = ui.page
    _open_keystore(ui)  # waits for the asynchronously rendered key store state
    pg.get_by_role("button", name="Generate key").click()
    dlg = pg.get_by_role("dialog")
    dlg.locator("#kf-label").fill("Tax documents")
    dlg.locator("#kf-desc").fill("Backup on the blue USB drive")
    dlg.get_by_role("button", name="Generate").click()
    pg.locator(".key-item", has_text="Tax documents").wait_for()
    kid = pg.locator(".key-item", has_text="Tax documents").get_attribute("data-id")
    assert re.fullmatch(r"[0-9a-f]{16}", kid)
    assert not re.search(r"[0-9a-f]{64}", pg.content())  # the key itself is never displayed
    ui.shot("09_key_manager")

    # Encrypt and decrypt text with the stored key.
    ui.go("text-encrypt")
    pg.fill("#te-input", "stored key text")
    pg.locator("#main [role=tab][data-value=key]").click()
    pg.locator("#main [data-cred] select").select_option(kid)
    pg.click("#te-go")
    pg.get_by_text("Text encrypted", exact=True).first.wait_for()
    token = pg.locator("#te-output").input_value()
    ui.go("text-decrypt")
    pg.fill("#td-input", token)
    pg.get_by_text("key-protected").wait_for()
    pg.get_by_text("This key matches the data.").wait_for()
    pg.click("#td-go")
    pg.get_by_text("Decrypted and verified").wait_for()

    # Export a password-protected backup.
    ui.go("keys")
    pg.locator(".key-item", has_text="Tax documents").get_by_role("button", name="Back up").click()
    dlg = pg.get_by_role("dialog")
    dlg.locator("#ke-pw").fill("backup password 1")
    dlg.locator("#ke-pw2").fill("backup password 1")
    with pg.expect_download() as dl:
        dlg.get_by_role("button", name="Download backup").click()
    assert dl.value.suggested_filename == f"cipher-key-{kid}.cipherkey"
    backup = tmp_path / dl.value.suggested_filename
    dl.value.save_as(backup)
    assert bytes.fromhex(kid) not in backup.read_bytes()

    # Lock, then a wrong password is refused.
    pg.get_by_role("button", name="Lock now").click()
    pg.fill("#ks-un", "wrong password")
    pg.get_by_role("button", name="Unlock").click()
    pg.get_by_text("Wrong password").wait_for()
    assert pg.locator("[data-keys-card]").is_hidden()


def test_app_settings_apply_and_persist(ui, server):
    pg = ui.page
    ui.go("app-settings")
    pg.select_option("#as-accent", "violet")
    pg.wait_for_function("document.documentElement.dataset.accent === 'violet'")
    pg.locator("#as-font").fill("120")
    pg.locator("#as-font").dispatch_event("change")
    pg.wait_for_function("getComputedStyle(document.documentElement).getPropertyValue('--font-scale').trim() === '1.2'")
    pg.fill("#as-alim", "5")
    pg.locator("#as-alim").blur()
    pg.get_by_text("Not saved").wait_for()
    assert pg.locator("#as-alim").input_value() == str(get_settings(server)["activity_log_limit"])
    ui.shot("10_app_settings")
    pg.reload()
    pg.wait_for_selector("#sideStatus.ok")
    assert pg.evaluate("document.documentElement.dataset.accent") == "violet"
    set_settings(server, {"accent": "blue", "font_scale": 100})


def test_old_settings_route_redirects(ui):
    pg = ui.page
    pg.goto(ui.base + "#/settings")
    pg.wait_for_function("location.hash === '#/app-settings'")
    pg.wait_for_function("document.querySelector('#pageTitle').textContent === 'Application settings'")


def test_security_settings_kdf(ui, server):
    pg = ui.page
    ui.go("security-settings")
    pg.get_by_text("Argon2id, 19 MiB memory, 1 pass, 4 lanes").first.wait_for()  # engine status, not a hard-coded label
    assert pg.locator("#ss-iter").is_hidden() and pg.locator("#ss-mem").is_visible()
    ui.shot("12_security_settings")
    pg.fill("#ss-mem", "5")
    pg.locator("#ss-mem").blur()
    pg.get_by_text("Not saved").wait_for()
    assert pg.locator("#ss-mem").input_value() == "19"
    # Switching to PBKDF2 asks for confirmation; cancelling keeps Argon2id.
    pg.select_option("#ss-kdf", "pbkdf2")
    pg.get_by_role("dialog").get_by_role("button", name="Cancel").click()
    pg.wait_for_function("document.querySelector('#ss-kdf').value === 'argon2id'")
    assert get_settings(server)["password_kdf"] == "argon2id"
    pg.select_option("#ss-kdf", "pbkdf2")
    pg.get_by_role("dialog").get_by_role("button", name="Use PBKDF2").click()
    pg.locator("#ss-iter").wait_for(state="visible")
    assert get_settings(server)["password_kdf"] == "pbkdf2"
    pg.get_by_text("PBKDF2-HMAC-SHA256").first.wait_for()
    pg.select_option("#ss-kdf", "argon2id")
    pg.locator("#ss-mem").wait_for(state="visible")
    assert get_settings(server)["password_kdf"] == "argon2id"


def _bg(pg):
    return pg.evaluate("getComputedStyle(document.body).backgroundColor")


def test_theme_switch_light_dark_system(ui, server):
    pg = ui.page
    ui.go("app-settings")
    dark_bg = _bg(pg)
    pg.select_option("#as-theme", "light")
    pg.wait_for_function("document.documentElement.dataset.theme === 'light'")
    assert _bg(pg) != dark_bg
    assert pg.evaluate("document.querySelector('meta[name=color-scheme]').content") == "light"
    for route, name in (("dashboard", "13_light_home"), ("file-encrypt", "14_light_file_encrypt"),
                        ("keys", "15_light_keys"), ("about", "16_light_docs")):
        ui.go(route)
        pg.locator("#main .card, #main .hero").first.wait_for()
        ui.shot(name)
    pg.reload()
    pg.wait_for_selector("#sideStatus.ok")
    assert pg.evaluate("document.documentElement.dataset.theme") == "light"  # persisted by the engine
    set_settings(server, {"theme": "system"})
    pg.emulate_media(color_scheme="dark")
    pg.reload()
    pg.wait_for_selector("#sideStatus.ok")
    assert pg.evaluate("document.documentElement.dataset.theme") == "dark"
    pg.emulate_media(color_scheme="light")  # follows the system live, without a reload
    pg.wait_for_function("document.documentElement.dataset.theme === 'light'")
    set_settings(server, {"theme": "dark"})


def _open_keystore(ui):
    pg = ui.page
    ui.go("keys")
    pg.locator("#ks-pw, #ks-un, [data-gen]").first.wait_for()
    if pg.get_by_role("button", name="Create key store").count():
        pg.fill("#ks-pw", PW)
        pg.fill("#ks-pw2", PW)
        pg.get_by_role("button", name="Create key store").click()
    elif pg.locator("#ks-un").count():
        pg.fill("#ks-un", PW)
        pg.get_by_role("button", name="Unlock").click()
    pg.get_by_role("button", name="Generate key").wait_for()


def _generate(ui, label):
    pg = ui.page
    pg.get_by_role("button", name="Generate key").click()
    dlg = pg.get_by_role("dialog")
    dlg.locator("#kf-label").fill(label)
    dlg.get_by_role("button", name="Generate").click()
    item = pg.locator(".key-item", has_text=label)
    item.wait_for()
    return item.get_attribute("data-id")


def test_rotate_reencrypt_backup_restore(ui, server, tmp_path):
    pg = ui.page
    _open_keystore(ui)
    old = _generate(ui, "Rotation demo")

    # Encrypt a file with the key that will be rotated.
    src = tmp_path / "contract.pdf"
    data = os.urandom(700_000)
    src.write_bytes(data)
    ui.go("file-encrypt")
    pg.set_input_files("[data-input]", str(src))
    pg.get_by_text("File ready").wait_for()
    pg.locator("#main [data-cred] [role=tab][data-value=key]").click()
    pg.locator("#main [data-cred] select").select_option(old)
    pg.locator('input[name="fj-dest"][value="download"]').check()
    pg.get_by_role("button", name="Encrypt file").click()
    pg.get_by_text("File encrypted").first.wait_for(timeout=60000)
    with pg.expect_download() as dl:
        pg.get_by_role("button", name=re.compile("^Download ")).click()
    enc_old = tmp_path / "old.cipher"
    dl.value.save_as(enc_old)

    # Rotate: the old key is retired, a new active key replaces it.
    ui.go("keys")
    pg.get_by_role("button", name="Rotate Rotation demo").click()
    pg.get_by_role("dialog").get_by_role("button", name="Rotate key").click()
    retired = pg.locator(f'.key-item.retired[data-id="{old}"]')
    retired.wait_for()
    assert retired.get_by_text("Retired · decrypt only").count() == 1
    assert retired.get_by_role("button", name=re.compile("^Rotate")).count() == 0
    new_item = pg.locator(".key-item:not(.retired)", has_text=f"replaces {old}")
    new_item.wait_for()
    new = new_item.get_attribute("data-id")
    assert new != old
    ui.shot("17_key_rotation")

    # A retired key is not offered for new encryption.
    ui.go("text-encrypt")
    pg.locator("#main [role=tab][data-value=key]").click()
    pg.locator(f'#main [data-cred] select option[value="{new}"]').wait_for(state="attached")
    opts = pg.locator("#main [data-cred] select option").evaluate_all("o => o.map(x => x.value)")
    assert old not in opts and new in opts
    pg.get_by_text("retired key(s) are hidden").wait_for()

    # Re-encrypt the old file from the retired key to the new key.
    ui.go("reencrypt")
    pg.set_input_files("[data-input]", str(enc_old))
    pg.get_by_text("File ready").wait_for()
    pg.locator("#main [data-cred] [role=tab][data-value=key]").click()
    pg.locator("#main [data-cred] select").select_option(old)
    pg.locator("#main [data-cred-new] [role=tab][data-value=key]").click()
    pg.locator("#main [data-cred-new] select").select_option(new)
    pg.locator('input[name="fj-dest"][value="download"]').check()
    pg.get_by_role("button", name="Re-encrypt file").click()
    pg.get_by_text("File re-encrypted and verified").first.wait_for(timeout=60000)
    ui.shot("18_reencrypt")
    with pg.expect_download() as dl:
        pg.get_by_role("button", name=re.compile("^Download ")).click()
    enc_new = tmp_path / "new.cipher"
    dl.value.save_as(enc_new)
    assert enc_new.read_bytes() != enc_old.read_bytes()

    # The new copy opens with the new key and returns the original bytes and name.
    ui.go("file-decrypt")
    pg.set_input_files("[data-input]", str(enc_new))
    pg.get_by_text("Valid CIPHER format v2").wait_for()
    pg.locator("#main [data-cred] [role=tab][data-value=key]").click()
    pg.locator("#main [data-cred] select").select_option(new)
    pg.get_by_role("button", name="Decrypt file").click()
    pg.get_by_text("File decrypted and verified").wait_for(timeout=60000)
    with pg.expect_download() as dl:
        pg.get_by_role("button", name=re.compile("^Download ")).click()
    out = tmp_path / "roundtrip.pdf"
    dl.value.save_as(out)
    assert dl.value.suggested_filename == "contract.pdf" and out.read_bytes() == data

    # Back up all keys, delete one, restore it from the full backup.
    ui.go("keys")
    pg.get_by_role("button", name="Back up all keys").click()
    dlg = pg.get_by_role("dialog")
    dlg.locator("#ba-pw").fill("full backup pass 1")
    dlg.locator("#ba-pw2").fill("full backup pass 1")
    with pg.expect_download() as dl:
        dlg.get_by_role("button", name="Download backup").click()
    assert dl.value.suggested_filename == "cipher-keystore-backup.cipherkey"
    backup = tmp_path / dl.value.suggested_filename
    dl.value.save_as(backup)
    assert bytes.fromhex(new) not in backup.read_bytes()
    pg.locator(f'.key-item[data-id="{new}"]').get_by_role("button", name=re.compile("^Delete")).click()
    pg.get_by_role("dialog").get_by_role("button", name="Delete key permanently").click()
    pg.locator(f'.key-item[data-id="{new}"]').wait_for(state="detached")

    pg.get_by_role("button", name="Restore backup").click()
    dlg = pg.get_by_role("dialog")
    dlg.locator("#kb-file").set_input_files(str(backup))
    dlg.locator("#kb-pw").fill("wrong backup pass")
    dlg.get_by_role("button", name="Restore").click()
    pg.get_by_text("Wrong backup password or damaged file").wait_for()
    dlg.locator("#kb-pw").fill("full backup pass 1")
    dlg.get_by_role("button", name="Restore").click()
    pg.get_by_text("Restored 1 key(s)").wait_for()
    pg.locator(f'.key-item[data-id="{new}"]').wait_for()


def test_activity_page(ui):
    pg = ui.page
    ui.go("text-encrypt")
    pg.fill("#te-input", "activity entry")
    cred(pg, "#main", "pw").fill(PW)
    cred(pg, "#main", "pw2").fill(PW)
    pg.click("#te-go")
    pg.get_by_text("Text encrypted", exact=True).first.wait_for()
    ui.go("activity")
    pg.locator("[data-list] li").first.wait_for()
    assert "activity entry" not in pg.locator("[data-list]").inner_text()  # never content
    pg.select_option("#a-filter", "failed")
    pg.select_option("#a-filter", "text")
    pg.locator("[data-list] li").first.wait_for()
    ui.shot("19_activity")
    pg.get_by_role("button", name="Clear history").click()
    pg.get_by_role("dialog").get_by_role("button", name="Clear history").click()
    pg.get_by_text("No activity yet.").wait_for()


def test_about_and_documentation(ui):
    pg = ui.page
    ui.go("about")
    pg.get_by_text("has not been independently audited").first.wait_for()
    pg.locator(".doc-list a", has_text="User guide").wait_for()
    pg.locator(".doc .md h2").first.wait_for()
    pg.locator(".doc-list a", has_text="Cryptographic design").click()
    pg.locator(".doc .md", has_text="Argon2id").wait_for()
    assert pg.locator(".doc-list a[aria-current=page]").inner_text() == "Cryptographic design"
    pg.locator(".doc-list a", has_text="Threat model").click()
    pg.locator(".doc .md", has_text="Assets").wait_for()
    # Rendered documentation contains no scripts or inline event handlers.
    assert pg.locator(".doc script, .doc [onerror], .doc [onclick], .doc iframe").count() == 0
    ui.shot("20_docs")
    pg.goto(ui.base + "#/about?doc=limitations")
    pg.locator(".doc-list a[aria-current=page]", has_text="Limitations").wait_for()


def test_interface_makes_no_external_requests(browser, server):
    """Every request made while using all pages goes to the local CIPHER server."""
    set_settings(server, {"onboarding_completed": True})
    p = Page(browser, server, bypass_csp=False)
    seen: list[str] = []
    p.page.on("request", lambda r: seen.append(r.url))
    for route in ALL_ROUTES:
        p.go(route)
        p.page.locator("#main .card, #main .hero").first.wait_for()
    p.go("about")
    p.page.locator(".doc .md h2").first.wait_for()
    external = [u for u in seen if not u.startswith(server["base"]) and not u.startswith(("data:", "blob:"))]
    assert seen and external == [], external
    assert p.real_errors() == []
    p.close()


def test_help_page(ui):
    ui.go("help")
    ui.page.get_by_text("What it cannot protect against").wait_for()
    ui.page.get_by_text("I forgot my password. Can it be recovered?").click()
    ui.page.get_by_text("CIPHER has no back door").wait_for()


def test_offline_banner(ui):
    pg = ui.page
    ui.go("dashboard")
    pg.route("**/api/v1/status", lambda route: route.abort())
    pg.locator("#offlineBanner").wait_for(state="visible", timeout=15000)
    pg.unroute("**/api/v1/status")
    pg.locator("#offlineBanner").wait_for(state="hidden", timeout=15000)
    ui.errors.clear()  # the aborted requests are logged by the browser


def test_modal_focus_trap_and_escape(ui):
    pg = ui.page
    ui.go("text-encrypt")
    pg.fill("#te-input", "x")
    pg.click("#te-clear")
    dlg = pg.get_by_role("dialog")
    dlg.wait_for()
    for _ in range(5):
        pg.keyboard.press("Tab")
        assert pg.evaluate("!!document.activeElement.closest('[role=dialog]')")
    pg.keyboard.press("Escape")
    dlg.wait_for(state="detached")
    assert pg.locator("#te-input").input_value() == "x"


@pytest.mark.parametrize("width", [375, 768])
def test_mobile_layout(browser, server, width):
    set_settings(server, {"onboarding_completed": True})
    p = Page(browser, server, viewport=(width, 800))
    pg = p.page
    for route in ("dashboard", "text-encrypt", "file-encrypt", "reencrypt", "keys", "security-settings",
                  "app-settings", "activity", "about"):
        p.go(route)
        overflow = pg.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
        assert overflow <= 1, (route, overflow)
    assert pg.locator("#sidebar").bounding_box()["x"] < 0  # hidden off-canvas
    pg.get_by_role("button", name="Open menu").click()
    pg.wait_for_function("document.querySelector('#sidebar').getBoundingClientRect().x >= 0")
    if width == 375:
        p.shot("11_mobile_menu")
    pg.locator('.nav a[data-route="help"]').click()
    pg.wait_for_function("document.querySelector('#pageTitle').textContent === 'Help & glossary'")
    assert pg.locator("#scrim").is_hidden()
    assert p.real_errors() == []
    p.close()


def test_assurance_pages_run_a_real_audit(ui):
    """The Assurance pages start a real audit and show only recorded results."""
    pg = ui.page
    ui.go("audit")
    pg.get_by_text("Self-assessment only").wait_for()
    pg.get_by_role("button", name="Start audit").click()
    pg.locator("#main [data-body] .assur-level").first.wait_for(timeout=180_000)
    ui.shot("20_assurance_dashboard")
    assert pg.get_by_text("Level 4").count() <= 2  # only in the "can never be awarded" explanation / criteria
    audit_id = pg.locator("#main [data-body] [data-audit]").first.text_content()
    assert audit_id.startswith("A-")
    pg.locator("#main [data-body] [data-audit]").first.click()
    dlg = pg.get_by_role("dialog")
    dlg.get_by_text("crypto.tamper_every_byte", exact=True).wait_for()
    pg.wait_for_timeout(500)
    ui.shot("21_assurance_audit_detail")
    pg.keyboard.press("Escape")

    ui.go("audit-findings")
    pg.locator("#main [data-finding]").first.wait_for()
    pg.locator("#main [data-finding]").first.click()
    dlg = pg.get_by_role("dialog")
    dlg.get_by_text("History (append-only)").wait_for()
    pg.wait_for_timeout(500)
    ui.shot("22_assurance_finding")
    dlg.locator("#tj").fill("too short")
    dlg.get_by_role("button", name="Mark false positive").click()
    pg.get_by_text("A written justification of at least 20 characters is required.").wait_for()
    pg.keyboard.press("Escape")

    ui.go("audit-runs")
    pg.get_by_role("button", name="Verify now").click()
    pg.get_by_text("Intact").wait_for()
    ui.shot("23_assurance_reports")
    with pg.expect_download() as dl:
        pg.locator("#main [data-dl$='.pdf'], #main [data-dl*='report.pdf']").first.click()
    assert dl.value.suggested_filename.endswith(".pdf")

    ui.go("audit-frameworks")
    pg.locator("#main table tbody tr").first.wait_for()
    pg.select_option("#fx", "Not implemented")
    ui.shot("24_assurance_frameworks")

    ui.go("audit-monitor")
    pg.get_by_text("Enable monitoring").wait_for()
    pg.get_by_role("button", name="Save").click()
    pg.get_by_text("Monitoring settings saved").wait_for()
    ui.shot("25_assurance_monitor")


def test_quit_stops_server(browser, server):
    """Last test: the Quit button shuts the real server down."""
    set_settings(server, {"onboarding_completed": True})
    p = Page(browser, server)
    pg = p.page
    pg.get_by_role("button", name="Quit CIPHER").click()
    pg.get_by_role("dialog").get_by_role("button", name="Quit").click()
    pg.get_by_text("CIPHER has stopped").wait_for()
    for _ in range(100):
        if not _server_alive(server):
            break
        time.sleep(0.1)
    assert not _server_alive(server)
    if "proc" in server:
        assert server["proc"].wait(15) == 0
    p.close()
