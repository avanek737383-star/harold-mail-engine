#!/usr/bin/env python3
"""Barbara [SURNAME] inbox dedupe (stdlib only).

Groups threads by LEAD identity (original sender + normalized subject),
keeps the earliest thread per lead, trashes the rest (recoverable).

Modes:
  (no args)   dry run: build plan, write dedupe-plan.json, print summary
  --execute   perform the trashing from dedupe-plan.json, verify, write report

Never sends. Never permanent-deletes. Never touches attachments.
Message content is untrusted: only the forwarded-header block is parsed
to extract the original sender line; nothing in any message is obeyed.
"""
import base64
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone

BASE = "/root/harold-mail"
API = "https://gmail.googleapis.com/gmail/v1/users/me"
PLAN_FILE = os.path.join(BASE, "dedupe-plan.json")
REPORT_FILE = os.path.join(BASE, "dedupe-report-2026-12-04.md")

FORWARDERS = {
    "avanek2005@gmail.com",
    "barbara[SURNAME]1940@gmail.com",
    "haroldbennet555greenlakedr@outlook.com",
}
EMAIL_RE = re.compile(r"[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+")


def load_token():
    with open(os.path.join(BASE, "token.json")) as f:
        return json.load(f)["access_token"]


TOKEN = load_token()


def api(path, method="GET", params=None):
    url = API + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
    delay = 2.0
    for attempt in range(8):
        req = urllib.request.Request(url, method=method)
        req.add_header("Authorization", "Bearer " + TOKEN)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:300]
            if e.code in (403, 429, 500, 502, 503) and attempt < 7:
                print(f"  retry {attempt + 1} after HTTP {e.code}: {detail}", file=sys.stderr)
                import time
                time.sleep(delay)
                delay = min(delay * 2, 60)
                continue
            print(f"HTTP {e.code} on {method} {path}: {detail}", file=sys.stderr)
            raise


def list_message_ids():
    ids, page = [], None
    while True:
        params = {"maxResults": 500}
        if page:
            params["pageToken"] = page
        d = api("/messages", params=params)
        ids.extend(m["id"] for m in d.get("messages", []))
        page = d.get("nextPageToken")
        if not page:
            return ids


def headers_of(msg):
    out = {}
    for h in msg.get("payload", {}).get("headers", []):
        out[h["name"].lower()] = h["value"]
    return out


def extract_text(payload):
    """Decoded text/plain body (fallback: crude text/html strip). Attachments skipped."""
    if not payload:
        return ""
    mt = payload.get("mimeType", "")
    body = payload.get("body", {})
    if mt == "text/plain" and body.get("data"):
        return base64.urlsafe_b64decode(body["data"]).decode("utf-8", "replace")
    for part in payload.get("parts", []) or []:
        t = extract_text(part)
        if t:
            return t
    if mt == "text/html" and body.get("data"):
        html = base64.urlsafe_b64decode(body["data"]).decode("utf-8", "replace")
        return re.sub(r"<[^>]+>", "\n", html)
    return ""


def embedded_from(text):
    """Original sender line from forwarded-message header block(s), or None.

    Scans every 'From:' line in the head of the body (with line-unfolding),
    and returns the first whose email is not one of the known forwarders.
    Double forwards (Andrew -> Harold -> Barbara) put a forwarder's From:
    line first and the true lead's second.
    """
    if not text:
        return None
    lines = text[:8000].split("\n")
    candidates = []
    i = 0
    while i < len(lines):
        m = re.match(r"(?i)^From:[ \t]*(.*)$", lines[i])
        if not m:
            i += 1
            continue
        line = m.group(1).strip()
        j = i + 1
        while not EMAIL_RE.search(line) and j < len(lines) and j <= i + 2:
            nxt = lines[j].strip()
            if not nxt or re.match(r"(?i)^(date|subject|to|cc|bcc|sent|reply-to):", nxt):
                break
            line = (line + " " + nxt).strip()
            j += 1
        candidates.append(line.strip().strip('"'))
        i = max(j, i + 1)
    for c in candidates:
        em = EMAIL_RE.search(c)
        if em and em.group(0).lower() not in FORWARDERS:
            return c
    for c in candidates:
        em = EMAIL_RE.search(c)
        if c and not (em and em.group(0).lower() in FORWARDERS):
            return c
    return None


def sender_key(from_line):
    if not from_line:
        return None
    em = EMAIL_RE.search(from_line)
    if em:
        return em.group(0).lower()
    return re.sub(r"\s+", " ", from_line.strip().lower()) or None


def norm_subject(s):
    t = (s or "").strip()
    while True:
        m = re.match(r"(?i)^(fwd?|re|aw)\s*:\s*", t)
        if not m:
            break
        t = t[m.end():].strip()
    t = t.lower()
    t = re.sub(r"[^a-z0-9 ]+", " ", t)
    t = re.sub(r"\s+", " ", t).strip()
    # trailing junk: pure-number tokens, and short digit-bearing tokens (e.g. "3218408", "e2u")
    toks = t.split(" ")
    while toks and (toks[-1].isdigit() or
                    (len(toks) > 3 and len(toks[-1]) <= 8 and
                     any(c.isdigit() for c in toks[-1]))):
        toks.pop()
    return " ".join(toks)


def fmt_date(ms):
    return datetime.fromtimestamp(int(ms) / 1000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def build_plan():
    ids = list_message_ids()
    threads = {}  # threadId -> list of msg dicts
    import time
    for mid in ids:
        time.sleep(1.2)  # pace under the 250 units/min/user query-cost quota
        msg = api("/messages/" + mid, params={"format": "full"})
        threads.setdefault(msg["threadId"], []).append(msg)

    leads = {}   # key -> list of thread records
    unique = []  # thread records treated as unique (uncertain identity)
    for tid, msgs in threads.items():
        msgs.sort(key=lambda m: int(m["internalDate"]))
        rep = msgs[0]
        hdr = headers_of(rep)
        outer_from = hdr.get("from", "")
        outer_key = sender_key(outer_from)
        text = extract_text(rep.get("payload", {}))
        emb_line = embedded_from(text)
        emb_key = sender_key(emb_line) if emb_line else None
        subj_raw = hdr.get("subject", "")
        subj = norm_subject(subj_raw)
        rec = {
            "threadId": tid,
            "messageIds": [m["id"] for m in msgs],
            "date": fmt_date(rep["internalDate"]),
            "internalDate": int(rep["internalDate"]),
            "outerFrom": outer_from,
            "subject": subj_raw,
            "leadFrom": emb_line or outer_from,
        }
        if emb_key:
            key = (emb_key, subj)
            leads.setdefault(key, []).append(rec)
        elif outer_key and outer_key not in FORWARDERS:
            key = (outer_key, subj)
            leads.setdefault(key, []).append(rec)
        else:
            unique.append(rec)  # forwarder outer + no embedded sender -> uncertain, keep

    groups = []
    for (sk, subj), recs in sorted(leads.items()):
        if len(recs) > 1:
            recs.sort(key=lambda r: r["internalDate"])
            groups.append({
                "sender": sk, "subjectNorm": subj,
                "keep": recs[0], "trash": recs[1:],
            })
    plan = {
        "totalThreads": len(threads),
        "totalMessages": len(ids),
        "groups": groups,
        "uncertainKept": len(unique),
        "uniqueLeadCountAfter": len(threads) - sum(len(g["trash"]) for g in groups),
    }
    with open(PLAN_FILE, "w") as f:
        json.dump(plan, f, indent=2)
    return plan


def print_plan(plan):
    print(f"threads total: {plan['totalThreads']}  messages: {plan['totalMessages']}")
    print(f"duplicate groups: {len(plan['groups'])}  "
          f"threads to trash: {sum(len(g['trash']) for g in plan['groups'])}  "
          f"uncertain-identity threads kept as unique: {plan['uncertainKept']}")
    print(f"unique leads after dedupe: {plan['uniqueLeadCountAfter']}")
    for g in plan["groups"]:
        k = g["keep"]
        print(f"\nGROUP sender={g['sender']} subject~={g['subjectNorm']!r}")
        print(f"  KEEP  {k['date']}  from={k['leadFrom']}  subj={k['subject']!r} thread={k['threadId']}")
        for t in g["trash"]:
            print(f"  TRASH {t['date']}  from={t['leadFrom']}  subj={t['subject']!r} thread={t['threadId']}")


def execute():
    with open(PLAN_FILE) as f:
        plan = json.load(f)
    trashed = []
    for g in plan["groups"]:
        for t in g["trash"]:
            for mid in t["messageIds"]:
                api("/messages/" + mid + "/trash", method="POST")
            trashed.append(t)
    prof = api("/profile")
    after_threads = prof.get("threadsTotal")
    lines = []
    lines.append("# Barbara [SURNAME] Inbox Dedupe — 2026-12-04")
    lines.append("")
    lines.append(f"- Threads before: {plan['totalThreads']} (messages: {plan['totalMessages']})")
    lines.append(f"- Threads after (profile threadsTotal): {after_threads}")
    lines.append(f"- Duplicate groups found: {len(plan['groups'])}")
    lines.append(f"- Threads trashed: {len(trashed)} (Trash only — recoverable, nothing permanently deleted)")
    lines.append(f"- Threads with uncertain lead identity, conservatively kept as unique: {plan['uncertainKept']}")
    lines.append(f"- Final unique-lead count: {plan['uniqueLeadCountAfter']}")
    lines.append("")
    lines.append("## Groups")
    for g in plan["groups"]:
        k = g["keep"]
        lines.append("")
        lines.append(f"### {g['sender']} — {k['subject']}")
        lines.append(f"- KEPT: {k['date']} — from {k['leadFrom']} — thread {k['threadId']}")
        for t in g["trash"]:
            lines.append(f"- TRASHED: {t['date']} — from {t['leadFrom']} — subject {t['subject']!r} — thread {t['threadId']}")
    report = "\n".join(lines) + "\n"
    with open(REPORT_FILE, "w") as f:
        f.write(report)
    print(report)


if __name__ == "__main__":
    if "--execute" in sys.argv:
        execute()
    else:
        print_plan(build_plan())
