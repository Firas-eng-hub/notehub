"""
The 'admin' victim. On each report, app.py spawns this process. It logs in with
the real admin credentials (which the student does NOT have) and opens /inbox.
The inbox renders reported note content via innerHTML, so any stored XSS fires
here, in the admin's origin, with the admin's HttpOnly session.
"""
import os
import time

from playwright.sync_api import sync_playwright

BASE = os.environ.get("BASE_URL", "http://127.0.0.1:5000")
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "adm_9f3c1e7b_v3ryS3cret")


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
        page = browser.new_page()
        page.goto(f"{BASE}/login")
        page.fill("input[name=username]", ADMIN_USER)
        page.fill("input[name=password]", ADMIN_PASS)
        page.click("button[type=submit]")
        page.wait_for_load_state("networkidle")
        page.goto(f"{BASE}/inbox")
        page.wait_for_load_state("networkidle")
        # Give any onerror/fetch payload time to run and exfiltrate.
        time.sleep(4)
        browser.close()


if __name__ == "__main__":
    main()
