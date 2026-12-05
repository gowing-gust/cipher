"""End-to-end tests of the graphical interface in a real browser (headless Chromium).

They start a real CIPHER server (with session-token protection and the normal
Content-Security-Policy) on a free local port and drive every page.
Skipped automatically when Playwright or its Chromium build is not installed:

    pip install playwright && python -m playwright install chromium

Set CIPHER_SCREENSHOTS=1 to save screenshots to documentation/screenshots/.
"""
from __future__ import annotations

import os
import re
import socket
import threading
import time
from pathlib import Path

import pytest

playwright_sync = pytest.importorskip("playwright.sync_api")
import uvicorn  # noqa: E402

from backend.api.app import create_app  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
SHOTS = ROOT / "documentation" / "screenshots"
TOKEN = "e2e-session-token-0123456789abcdef"
PW = "correct horse battery staple"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    data = tmp_path_factory.mktemp("e2e") / "data"
    app = create_app(data, ROOT / "frontend", access_token=TOKEN)
    app.state.ctx.settings.update({"pbkdf2_iterations": 210_000})
    port = _free_port()
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    app.state.ctx.server = srv
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield {"base": f"http://127.0.0.1:{port}/", "data": data, "ctx": app.state.ctx}
    srv.should_exit = True
    t.join(5)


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
        self.page.goto(self.base + f"?token={TOKEN}")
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
    server["ctx"].settings.update({"onboarding_completed": True})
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
    server["ctx"].settings.update({"onboarding_completed": False})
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
    assert server["ctx"].settings.settings.onboarding_completed is True
    pg.reload()
    pg.wait_for_selector("#sideStatus.ok")
    assert pg.get_by_role("dialog").count() == 0
    assert p.real_errors() == []
    p.close()


@pytest.mark.parametrize("route,title", [
    ("dashboard", "Dashboard"), ("text-encrypt", "Encrypt text"), ("text-decrypt", "Decrypt text"),
    ("file-encrypt", "Encrypt file"), ("file-decrypt", "Decrypt file"), ("keys", "Key manager"),
    ("settings", "Settings"), ("help", "Help & glossary"),
])
def test_navigation(ui, route, title):
    ui.go("dashboard")
    ui.page.locator(f'.nav a[data-route="{route}"]').click()
    ui.page.wait_for_function(f"document.querySelector('#pageTitle').textContent === {title!r}")
    assert ui.page.locator(f'.nav a[data-route="{route}"]').get_attribute("aria-current") == "page"
    assert ui.page.title() == f"{title} — CIPHER"


def test_app_works_under_real_csp(browser, server):
    """No bypass: every page renders and works with the production Content-Security-Policy."""
    server["ctx"].settings.update({"onboarding_completed": True})
    p = Page(browser, server, bypass_csp=False)
    pg = p.page
    r = pg.request.get(server["base"])
    assert "script-src 'self'" in r.headers["content-security-policy"]
    for route in ("text-encrypt", "text-decrypt", "file-encrypt", "file-decrypt", "keys", "settings", "help", "dashboard"):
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
    out = Path(server["ctx"].settings.output_dir())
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
    ui.go("keys")
    if pg.get_by_role("button", name="Create key store").count():
        pg.fill("#ks-pw", PW)
        pg.fill("#ks-pw2", PW)
        pg.get_by_role("button", name="Create key store").click()
    else:  # created by an earlier test run in this module
        pg.fill("#ks-un", PW)
        pg.get_by_role("button", name="Unlock").click()
    pg.get_by_role("button", name="Generate key").wait_for()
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


def test_settings_apply_and_persist(ui, server):
    pg = ui.page
    ui.go("settings")
    pg.select_option("#s-accent", "violet")
    pg.wait_for_function("document.documentElement.dataset.accent === 'violet'")
    pg.locator("#s-font").fill("120")
    pg.locator("#s-font").dispatch_event("change")
    pg.wait_for_function("getComputedStyle(document.documentElement).getPropertyValue('--font-scale').trim() === '1.2'")
    pg.fill("#s-iter", "5")
    pg.locator("#s-iter").blur()
    pg.get_by_text("Not saved").wait_for()
    assert pg.locator("#s-iter").input_value() == "210000"
    pg.get_by_text("cryptography").first.wait_for()
    ui.shot("10_settings")
    pg.reload()
    pg.wait_for_selector("#sideStatus.ok")
    assert pg.evaluate("document.documentElement.dataset.accent") == "violet"
    server["ctx"].settings.update({"accent": "blue", "font_scale": 100})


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
    server["ctx"].settings.update({"onboarding_completed": True})
    p = Page(browser, server, viewport=(width, 800))
    pg = p.page
    for route in ("dashboard", "text-encrypt", "file-encrypt", "keys", "settings"):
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


def test_quit_stops_server(browser, server):
    """Last test: the Quit button shuts the real server down."""
    server["ctx"].settings.update({"onboarding_completed": True})
    p = Page(browser, server)
    pg = p.page
    pg.get_by_role("button", name="Quit CIPHER").click()
    pg.get_by_role("dialog").get_by_role("button", name="Quit").click()
    pg.get_by_text("CIPHER has stopped").wait_for()
    for _ in range(100):
        if not server["ctx"].server.started or server["ctx"].server.should_exit:
            break
        time.sleep(0.05)
    assert server["ctx"].server.should_exit is True
    p.close()
