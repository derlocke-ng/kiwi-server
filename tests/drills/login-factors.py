"""The person's side of login-factors.sh, everything made up: login-factors.py passkey|password|totp|replace TOKEN (the token of a reset link)."""
import base64
import hashlib
import hmac
import json
import os
import re
import ssl
import struct
import subprocess
import sys
import time
import urllib.request

IDM = "https://id.lab.test:8443"


def totp(secret):
    h = hmac.new(secret, struct.pack(">Q", int(time.time()) // 30), hashlib.sha256).digest()
    o = h[-1] & 15
    return (struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 10 ** 6


def credentials(link, second):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE         # (a throwaway Kanidm on this very machine)

    def api(path, body):
        q = urllib.request.Request(IDM + "/v1/credential/" + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(q, context=ctx) as r:
            return json.load(r)
    session = api("_exchange_intent", link)[0]
    api("_update", [{"password": base64.b32encode(os.urandom(15)).decode().lower()}, session])
    if second:
        made = next(iter(api("_update", ["totpgenerate", session])["mfaregstate"].values()))
        api("_update", [{"totpverify": [totp(bytes(made["secret"])), "phone"]}, session])
    api("_commit", session)


def key_of_the_page():      # (a page with a certificate error gets no passkey: this one certificate counts, in this browser only)
    pem = subprocess.run(["openssl", "s_client", "-connect", "127.0.0.1:8443", "-servername", "id.lab.test"], input=b"", capture_output=True).stdout
    pub = subprocess.run(["openssl", "x509", "-pubkey", "-noout"], input=pem, capture_output=True).stdout
    return base64.b64encode(hashlib.sha256(subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub, capture_output=True).stdout).digest()).decode()


def passkey(link, replace):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        browser = p.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage", "--ignore-certificate-errors-spki-list=" + key_of_the_page()])
        page = browser.new_page()
        page.on("dialog", lambda d: d.accept())
        dev = page.context.new_cdp_session(page)
        dev.send("WebAuthn.enable", {"enableUI": False})
        dev.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True, "isUserVerified": True,
            "automaticPresenceSimulation": True}})

        def press(words, wait=2500):
            b = page.get_by_role("button", name=re.compile(words, re.I))
            if not b.count():
                print("no button %s on: %s" % (words, " ".join(page.inner_text("body").split())[:500]))
                sys.exit(1)
            b.first.click()
            page.wait_for_timeout(wait)
        page.goto("%s/ui/reset?token=%s" % (IDM, link), wait_until="networkidle")
        if replace:
            press("Remove")
        press("Add Passkey", 1500)
        if page.get_by_role("button", name=re.compile("Begin|Start|Enrol", re.I)).count():
            press("Begin|Start|Enrol", 3000)
        page.locator("input[type=text]:visible").first.fill("laptop")
        press("Submit|Finish|Add|Save")
        press("Save Changes", 3000)
        browser.close()


what, token = sys.argv[1:]
if what in ("passkey", "replace"):
    passkey(token, what == "replace")
else:
    credentials(token, what == "totp")
