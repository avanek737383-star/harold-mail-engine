#!/usr/bin/env python3
"""Barbara [SURNAME] Gmail OAuth helper (stdlib only).

Modes:
  --url            print the consent URL for Andrew to open AS BARBARA
  --exchange CODE  exchange the returned code, save token.json, verify identity
  --refresh        mint a fresh access token from the saved refresh token
Token + client secret live in /root/harold-mail/ (dir 700, files 600).
Never prints the client secret or the refresh token.
"""
import json
import os
import sys
import urllib.parse
import urllib.request

BASE = "/root/harold-mail"
CLIENT_FILE = os.path.join(BASE, "client_secret.json")
TOKEN_FILE = os.path.join(BASE, "token.json")
SCOPES = [
    "https://www.googleapis.com/auth/gmail.modify",
    "https://www.googleapis.com/auth/gmail.send",
]
REDIRECT_URI = "http://localhost"
AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"


def load_client():
    with open(CLIENT_FILE) as f:
        d = json.load(f)
    return d.get("installed") or d.get("web") or {}


def build_url(client):
    params = {
        "client_id": client["client_id"],
        "redirect_uri": REDIRECT_URI,
        "response_type": "code",
        "scope": " ".join(SCOPES),
        "access_type": "offline",
        "prompt": "consent",
    }
    return AUTH_URL + "?" + urllib.parse.urlencode(params)


def post_form(url, data):
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")
        print(f"HTTP {e.code} from token endpoint: {detail}", file=sys.stderr)
        raise


def save_token(tok):
    fd = os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(tok, f, indent=2)
    os.chmod(TOKEN_FILE, 0o600)


def exchange(client, code):
    tok = post_form(TOKEN_URL, {
        "code": code,
        "client_id": client["client_id"],
        "client_secret": client["client_secret"],
        "redirect_uri": REDIRECT_URI,
        "grant_type": "authorization_code",
    })
    if "refresh_token" not in tok:
        print("WARNING: no refresh_token in response (consent prompt may not have forced it)")
    save_token(tok)
    verify(tok["access_token"])


def verify(access_token):
    req = urllib.request.Request(
        "https://gmail.googleapis.com/gmail/v1/users/me/profile")
    req.add_header("Authorization", "Bearer " + access_token)
    with urllib.request.urlopen(req, timeout=30) as resp:
        prof = json.load(resp)
    print("SIGNED IN AS:", prof.get("emailAddress"))
    print("messagesTotal:", prof.get("messagesTotal"), "threadsTotal:", prof.get("threadsTotal"))


def refresh(client):
    with open(TOKEN_FILE) as f:
        saved = json.load(f)
    tok = post_form(TOKEN_URL, {
        "client_id": client["client_id"],
        "client_secret": client["client_secret"],
        "refresh_token": saved["refresh_token"],
        "grant_type": "refresh_token",
    })
    saved["access_token"] = tok["access_token"]
    saved["expires_in"] = tok.get("expires_in")
    save_token(saved)
    print("access token refreshed; expires_in:", tok.get("expires_in"))


def main():
    client = load_client()
    if "--url" in sys.argv:
        print(build_url(client))
    elif "--exchange" in sys.argv:
        code = sys.argv[sys.argv.index("--exchange") + 1]
        exchange(client, code.strip())
    elif "--refresh" in sys.argv:
        refresh(client)
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
