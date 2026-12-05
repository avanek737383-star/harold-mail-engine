#!/usr/bin/env python3
"""Harold mailbox auth: device-code flow for a PERSONAL Microsoft account.

Usage:
  HAROLD_CLIENT_ID=<app-id> python3 harold_auth.py            # interactive sign-in + consent
  HAROLD_CLIENT_ID=<app-id> python3 harold_auth.py --refresh  # refresh, print account info

Saves tokens to /root/harold-mail/token.json (mode 600). Never prints token values;
prints only the signed-in account's display name and mail address as verification.
"""
import json
import os
import sys
import time
import urllib.parse
import urllib.request

CLIENT_ID = os.environ.get("HAROLD_CLIENT_ID", "").strip()
TENANT = "consumers"
SCOPES = (
    "https://graph.microsoft.com/Mail.ReadWrite "
    "https://graph.microsoft.com/Mail.Send "
    "https://graph.microsoft.com/User.Read offline_access"
)
TOKEN_DIR = "/root/harold-mail"
TOKEN_FILE = os.path.join(TOKEN_DIR, "token.json")
BASE = f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0"


def post_form(url, data):
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


def save_tokens(tok):
    os.makedirs(TOKEN_DIR, exist_ok=True)
    tok = dict(tok)
    tok["saved_at"] = int(time.time())
    tmp = TOKEN_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(tok, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, TOKEN_FILE)


def whoami(access_token):
    req = urllib.request.Request("https://graph.microsoft.com/v1.0/me")
    req.add_header("Authorization", f"Bearer {access_token}")
    with urllib.request.urlopen(req, timeout=30) as resp:
        me = json.loads(resp.read().decode())
    print(f"SIGNED IN AS: {me.get('displayName')} <{me.get('mail') or me.get('userPrincipalName')}>")


def device_flow():
    if not CLIENT_ID:
        sys.exit("HAROLD_CLIENT_ID is not set")
    status, dc = post_form(f"{BASE}/devicecode", {"client_id": CLIENT_ID, "scope": SCOPES})
    if status != 200:
        sys.exit(f"devicecode failed ({status}): {dc.get('error_description', dc)}")
    print("=" * 60)
    print("GO TO:  ", dc["verification_uri"])
    print("CODE:   ", dc["user_code"])
    print("Sign in as HAROLD and approve the mail permissions.")
    print("=" * 60)
    deadline = time.time() + int(dc.get("expires_in", 900))
    interval = int(dc.get("interval", 5))
    while time.time() < deadline:
        time.sleep(interval)
        status, tok = post_form(
            f"{BASE}/token",
            {
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "client_id": CLIENT_ID,
                "device_code": dc["device_code"],
            },
        )
        if status == 200:
            save_tokens(tok)
            print("Token saved to", TOKEN_FILE)
            whoami(tok["access_token"])
            return
        err = tok.get("error", "")
        if err == "authorization_pending":
            continue
        if err == "slow_down":
            interval += 5
            continue
        sys.exit(f"token failed: {tok.get('error_description', tok)}")
    sys.exit("Timed out waiting for sign-in.")


def refresh():
    if not CLIENT_ID:
        sys.exit("HAROLD_CLIENT_ID is not set")
    with open(TOKEN_FILE) as f:
        saved = json.load(f)
    status, tok = post_form(
        f"{BASE}/token",
        {
            "grant_type": "refresh_token",
            "client_id": CLIENT_ID,
            "refresh_token": saved["refresh_token"],
            "scope": SCOPES,
        },
    )
    if status != 200:
        sys.exit(f"refresh failed ({status}): {tok.get('error_description', tok)}")
    # Graph may rotate the refresh token; keep the newest.
    if "refresh_token" not in tok:
        tok["refresh_token"] = saved["refresh_token"]
    save_tokens(tok)
    print("Refreshed OK.")
    whoami(tok["access_token"])


if __name__ == "__main__":
    if "--refresh" in sys.argv:
        refresh()
    else:
        device_flow()
