"""Optional end-to-end browser test of the graphical interface.

Requires:  pip install playwright && python -m playwright install chromium
Run:       python tests/e2e_ui.py
It starts its own server on 127.0.0.1:8799 with a temporary data directory,
drives every page in headless Chromium, and asserts the results.
Screenshots are written to ./e2e-screenshots/. Not collected by pytest.
"""
import asyncio
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import uvicorn  # noqa: E402
from playwright.async_api import async_playwright  # noqa: E402

from backend.api import create_app  # noqa: E402

PORT = 8799
B = f"http://127.0.0.1:{PORT}/"
SHOTS = ROOT / "e2e-screenshots"
WORK = Path(tempfile.mkdtemp())
PW = "correct horse battery"


def serve():
    uvicorn.run(create_app(WORK / "data", ROOT / "frontend"), host="127.0.0.1", port=PORT, log_level="warning")


def shot(name):
    return str(SHOTS / f"{name}.png")


async def main():
    SHOTS.mkdir(exist_ok=True)
    async with async_playwright() as p:
        br = await p.chromium.launch()
        # bypass_csp is needed only because Playwright injects evaluation scripts;
        # the application itself runs under a strict CSP.
        ctx = await br.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True, bypass_csp=True)
        pg = await ctx.new_page()
        errors = []
        pg.on("pageerror", lambda e: errors.append(str(e)))

        await pg.goto(B)
        await pg.wait_for_selector("#sideStatus.ok")
        await pg.screenshot(path=shot("01_dashboard"))

        # --- text encryption
        await pg.goto(B + "#/text-encrypt")
        msg = "Hello from CIPHER ✓ 🔐 — ünïcödé"
        await pg.fill("#teInput", msg)
        await pg.fill("#te-pw", PW)
        await pg.fill("#te-pw2", PW)
        await pg.click("#teBtn")
        await pg.wait_for_function("document.querySelector('#teOutput').value.startsWith('CIPHER1.')")
        token = await pg.input_value("#teOutput")
        await pg.screenshot(path=shot("02_text_encrypt"))
        async with pg.expect_download() as d:
            await pg.click("#teExport")
        exported = WORK / "message.cipher"
        await (await d.value).save_as(exported)
        assert exported.read_bytes()[:6] == b"CIPHER"

        # --- text decryption: wrong password fails closed, right one succeeds
        await pg.goto(B + "#/text-decrypt")
        await pg.fill("#tdInput", token)
        await pg.fill("#td-pw", "wrong password")
        await pg.click("#tdBtn")
        await pg.wait_for_selector("#tdErr:not([hidden])")
        assert "Decryption failed" in await pg.inner_text("#tdErr")
        assert await pg.input_value("#tdOutput") == ""
        await pg.fill("#td-pw", PW)
        await pg.click("#tdBtn")
        await pg.wait_for_function("document.querySelector('#tdOutput').value.length > 0")
        assert await pg.input_value("#tdOutput") == msg
        await pg.screenshot(path=shot("03_text_decrypt"))
        # import of the exported binary file
        await pg.click("#tdClear")
        await pg.set_input_files("#tdFile", str(exported))
        await pg.fill("#td-pw", PW)
        await pg.click("#tdBtn")
        await pg.wait_for_function("document.querySelector('#tdOutput').value.length > 0")
        assert await pg.input_value("#tdOutput") == msg

        # --- key manager
        await pg.goto(B + "#/keys")
        await pg.wait_for_selector("#ksCreate")
        await pg.fill("#ksPw", "keystore password")
        await pg.fill("#ksPw2", "keystore password")
        await pg.click("#ksCreate")
        await pg.wait_for_selector("#ksLock")
        await pg.fill("#kgLabel", "Work documents")
        await pg.click("#kgBtn")
        await pg.wait_for_selector("#keysBody .kid")
        await pg.click("#rkGen")
        await pg.wait_for_function("document.querySelector('#rkOut').textContent.length === 64")
        await pg.screenshot(path=shot("04_keys"))
        await pg.click("#keysBody [data-act=export]")
        await pg.fill("#mx1", "backup password")
        await pg.fill("#mx2", "backup password")
        async with pg.expect_download() as d:
            await pg.click("#modalOk")
        assert (await d.value).suggested_filename.endswith(".cipherkey")

        # --- file encryption with the stored key
        sample = WORK / "sample.bin"
        sample.write_bytes(os.urandom(3_000_000))
        await pg.goto(B + "#/file-encrypt")
        await pg.set_input_files("#feFile", str(sample))
        await pg.click("#page-file-encrypt .seg button[data-m=key]")
        async with pg.expect_download() as d:
            await pg.click("#feBtn")
        enc = WORK / "sample.bin.cipher"
        await (await d.value).save_as(enc)
        await pg.screenshot(path=shot("05_file_encrypt"))

        # --- file decryption: inspect, verify, decrypt
        await pg.goto(B + "#/file-decrypt")
        await pg.set_input_files("#fdFile", str(enc))
        await pg.wait_for_selector("#fdMeta:not([hidden])")
        await pg.click("#fdVerify")
        await pg.wait_for_selector("#fdErr.ok")
        async with pg.expect_download() as d:
            await pg.click("#fdBtn")
        out = WORK / "sample.out"
        await (await d.value).save_as(out)
        assert out.read_bytes() == sample.read_bytes()
        await pg.screenshot(path=shot("06_file_decrypt"))

        # --- settings + responsive layout
        await pg.goto(B + "#/settings")
        await pg.wait_for_timeout(500)
        await pg.screenshot(path=shot("07_settings"), full_page=True)
        m = await ctx.new_page()
        await m.set_viewport_size({"width": 390, "height": 844})
        await m.goto(B)
        await m.wait_for_timeout(500)
        await m.screenshot(path=shot("08_mobile"))
        assert not errors, errors
        await br.close()
    print("E2E UI test passed. Screenshots in", SHOTS)


if __name__ == "__main__":
    threading.Thread(target=serve, daemon=True).start()
    time.sleep(1.5)
    asyncio.run(main())
