#!/usr/bin/env python3
"""Weekly Featured Exchange publisher for the Barbara [SURNAME] decoy pipeline.

Runs Fridays 16:00 America/Detroit from root's crontab on the NUC.

What it does, in order:
  1. Reads /root/harold-mail/barb_state.json (READ-ONLY; the Barb engine
     owns it) and finds CLOSED threads: status bounced/closed/quiet (or an
     explicit closed_at/bounced_at), or a thread that went quiet — no
     activity for 7+ days after at least one of Barb's replies was sent.
  2. A thread is ELIGIBLE only when at least 7 more days have passed
     since it closed, and it has never been featured before.
  3. Scores eligible threads automatically (scammer replies weigh most,
     then Barb's sent replies, total turns, an interleaving bonus, and a
     variety bonus for a category not featured before). The top thread
     wins — but only if the scammer actually replied at least once; a
     monologue is not an exchange, so some weeks publish nothing.
  4. Rebuilds the exchange (original lure from the forwarded Gmail
     thread, Barb's sent drafts from state, the scammer's replies found
     by sender search), sanitizes it, and applies the GATE: if any check
     fails, nothing publishes and the feature waits.
  5. Renders the feature into featured-exchange.html in a dedicated
     clone of the portfolio repo, rebuilds the search index, commits
     and pushes master.
  6. Drops the pending-notice flag the SMS digest sender consumes
     (/root/myserver/featured-notice-pending.json): on the next daily
     digest after publication, each subscriber gets exactly one extra
     text after the digest carrying the page link.

--dry-run: report eligibility, scores, the pick, and the sanitized
fragment + gate results, but change nothing (no clone edits, no push,
no flag, no pipeline-state writes, and no Gmail calls unless a thread
is actually eligible and picked).
"""
import datetime
import html
import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from zoneinfo import ZoneInfo

BASE = "/root/harold-mail"
BARB_STATE = os.path.join(BASE, "barb_state.json")
PIPE_STATE = os.path.join(BASE, "featured_exchange_state.json")
CLIENT_FILE = os.path.join(BASE, "client_secret.json")
TOKEN_FILE = os.path.join(BASE, "token.json")
SITE_CLONE = os.path.join(BASE, "site-clone")
NOTICE_FLAG = "/root/myserver/featured-notice-pending.json"
PAGE_NAME = "featured-exchange.html"
PAGE_URL = "https://andrewtvanekportfolio.online/featured-exchange"
GMAIL_API = "https://gmail.googleapis.com/gmail/v1/users/me"
TOKEN_URL = "https://oauth2.googleapis.com/token"

QUIET_DAYS = 7        # no activity after a Barb send => thread closed (quiet)
COOLDOWN_DAYS = 7     # a closed thread waits this long before it can feature
MAX_TURN_CHARS = 3000

CLOSED_STATUSES = {"closed", "bounced", "quiet", "done", "dead", "ended", "complete"}
CATEGORY_LABELS = {
    "tax": "fake tax-relief",
    "account": "fake account-lock",
    "delivery": "fake delivery",
    "finance": "fake finance",
    "prize": "fake prize",
    "settlement": "fake settlement",
    "shopping": "fake shopping-offer",
    "other": "scam",
}

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
URL_RE = re.compile(r"(?:https?://|www\.)\S+", re.I)
PHONE_RE = re.compile(r"(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}")
FORBIDDEN = ["barbara[SURNAME]", "[SURNAME]", "avanek", "vaneka", "andrew van ek", "<street-name>",
             "hudsonville", "<phone-fragment-1>", "<phone-fragment-2>", "<phone-fragment-3>", "haroldbennet555"]

DRY_RUN = "--dry-run" in sys.argv


def log(msg):
    stamp = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    print(f"[featured-exchange {stamp}] {msg}", flush=True)


def parse_ts(value):
    if not value:
        return None
    try:
        dt = datetime.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt


# ---------------------------------------------------------------- state

def load_pipe_state():
    try:
        with open(PIPE_STATE) as f:
            return json.load(f)
    except Exception:
        return {"featured": [], "last_run": None}


def save_pipe_state(state):
    tmp = PIPE_STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f, indent=2)
    os.replace(tmp, PIPE_STATE)
    os.chmod(PIPE_STATE, 0o600)


# ------------------------------------------------------------ eligibility

def thread_closure(thread, now):
    """Return (closed_at, kind) if the thread's lifecycle has ended."""
    sent = [d for d in thread.get("drafts", []) if d.get("sent")]
    status = str(thread.get("status") or "").lower()
    explicit = parse_ts(thread.get("closed_at") or thread.get("bounced_at"))
    if status in CLOSED_STATUSES or explicit:
        return (explicit or parse_ts(thread.get("last_activity")),
                status if status in CLOSED_STATUSES else "closed")
    last = parse_ts(thread.get("last_activity"))
    if sent and last and (now - last) >= datetime.timedelta(days=QUIET_DAYS):
        return last, "quiet"
    return None


def find_eligible(barb, featured_ids, now):
    eligible = []
    for tid, thread in (barb.get("threads") or {}).items():
        if tid in featured_ids:
            continue
        closure = thread_closure(thread, now)
        if not closure:
            continue
        closed_at, kind = closure
        if closed_at is None or (now - closed_at) < datetime.timedelta(days=COOLDOWN_DAYS):
            continue
        sent = [d for d in thread.get("drafts", []) if d.get("sent")]
        if not sent:
            continue  # Barb never actually wrote: no exchange to feature
        eligible.append({"thread_id": tid, "thread": thread,
                         "closed_at": closed_at, "closure_kind": kind,
                         "barb_sent": len(sent)})
    return eligible


# ---------------------------------------------------------------- gmail

def load_client():
    with open(CLIENT_FILE) as f:
        d = json.load(f)
    return d.get("installed") or d.get("web") or {}


def access_token():
    with open(TOKEN_FILE) as f:
        saved = json.load(f)
    token = saved.get("access_token")
    if token and _profile_ok(token):
        return token
    client = load_client()
    body = urllib.parse.urlencode({
        "client_id": client["client_id"],
        "client_secret": client["client_secret"],
        "refresh_token": saved["refresh_token"],
        "grant_type": "refresh_token",
    }).encode()
    req = urllib.request.Request(TOKEN_URL, data=body, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    with urllib.request.urlopen(req, timeout=30) as resp:
        fresh = json.load(resp)
    saved["access_token"] = fresh["access_token"]
    fd = os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(saved, f, indent=2)
    return fresh["access_token"]


def _profile_ok(token):
    try:
        req = urllib.request.Request(GMAIL_API + "/profile")
        req.add_header("Authorization", "Bearer " + token)
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status == 200
    except Exception:
        return False


def gmail_get(token, path, params=None):
    url = GMAIL_API + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url)
    req.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def barb_address(token):
    prof = gmail_get(token, "/profile")
    return str(prof.get("emailAddress") or "").lower()


def _part_text(part):
    """Recursively collect text/plain content from a Gmail payload."""
    if not part:
        return ""
    mime = part.get("mimeType") or ""
    body = part.get("body") or {}
    if mime == "text/plain" and body.get("data"):
        import base64
        return base64.urlsafe_b64decode(body["data"]).decode("utf-8", "replace")
    out = []
    for sub in part.get("parts") or []:
        out.append(_part_text(sub))
    return "\n".join(x for x in out if x)


def _forwarded_lure_body(text):
    """Extract the original lure body from inside a forwarded message."""
    if not text:
        return ""
    marker = re.search(r"-{5,}\s*Forwarded message\s*-{5,}", text)
    if marker:
        rest = text[marker.end():]
        lines = rest.splitlines()
        # Skip the forwarded header block (From:/Date:/Subject:/To:/Cc:)
        i = 0
        while i < len(lines) and (not lines[i].strip() or
                                 re.match(r"(?i)^(from|date|subject|to|cc|bcc):", lines[i])):
            i += 1
        return "\n".join(lines[i:]).strip()
    return text.strip()


def fetch_scammer_messages(token, lead_email, since_epoch):
    """All messages from the scammer address after the lead arrived."""
    found = []
    page_token = None
    while True:
        params = {"q": f"from:{lead_email}", "maxResults": 100}
        if page_token:
            params["pageToken"] = page_token
        listing = gmail_get(token, "/messages", params)
        for ref in listing.get("messages") or []:
            msg = gmail_get(token, f"/messages/{ref['id']}", {"format": "full"})
            if int(msg.get("internalDate", 0)) / 1000 < since_epoch:
                continue
            headers = {h["name"].lower(): h["value"]
                       for h in (msg.get("payload") or {}).get("headers", [])}
            found.append({
                "id": msg["id"],
                "thread_id": msg.get("threadId"),
                "at": int(msg.get("internalDate", 0)) / 1000,
                "from": headers.get("from", ""),
                "text": _part_text(msg.get("payload") or {}),
            })
        page_token = listing.get("nextPageToken")
        if not page_token:
            break
    found.sort(key=lambda m: m["at"])
    return found


# ------------------------------------------------------------- sanitize

def sanitize_text(text, barb_email, scammer_email):
    """Make one message body safe to publish. Returns plain text."""
    if not text:
        return ""
    text = html.unescape(str(text)).replace("\r\n", "\n").replace("\r", "\n")
    # The decoy's surname never publishes: collapse the full name first,
    # then any standalone surname mention becomes the first name alone.
    text = re.sub(r"(?i)\bbarbara\s+[SURNAME]\b", "Barbara", text)
    text = re.sub(r"(?i)\b[SURNAME]\b", "Barbara", text)
    text = URL_RE.sub("[link removed]", text)

    def _addr(match):
        addr = match.group(0).lower()
        if barb_email and addr == barb_email:
            return "Barb"
        if scammer_email and addr == scammer_email:
            return "the sender"
        return "[address removed]"

    text = EMAIL_RE.sub(_addr, text)
    text = re.sub(r"(?i)\b(dear|hello|hi|hey)\s+(mr\.?\s+)?avanek\b", r"\1 friend", text)
    text = re.sub(r"(?i)\bavanek\w*", "[name removed]", text)
    text = re.sub(r"(?i)\bvan\s+ek\b", "[name removed]", text)
    text = re.sub(r"(?i)\bandrew\b", "[name removed]", text)
    text = re.sub(r"(?i)\b<street-name>\b|\bhudsonville\b", "[place removed]", text)
    text = PHONE_RE.sub("[number removed]", text)
    # Collapse 3+ blank lines; trim trailing spaces per line.
    text = re.sub(r"\n{3,}", "\n\n", "\n".join(l.rstrip() for l in text.splitlines()))
    text = text.strip()
    if len(text) > MAX_TURN_CHARS:
        text = text[:MAX_TURN_CHARS].rstrip() + " […]"
    return text


def gate_check(fragment, barb_email, scammer_email):
    """Hard publication gate. Returns a list of violations (empty = pass)."""
    problems = []
    if EMAIL_RE.search(fragment):
        problems.append("an email address survived sanitization")
    if URL_RE.search(fragment):
        problems.append("a URL survived sanitization")
    if "href" in fragment:
        problems.append("fragment contains an href (links must be inert)")
    lowered = fragment.lower()
    for token in FORBIDDEN:
        if token in lowered:
            problems.append(f"forbidden token present: {token}")
    for addr, label in ((barb_email, "Barb's own address"), (scammer_email, "scammer address")):
        if addr and addr in lowered:
            problems.append(f"{label} present verbatim")
    return problems


# -------------------------------------------------------------- scoring

def score_candidate(cand, scammer_msgs, featured_categories):
    replies = len(scammer_msgs)
    turns = 1 + cand["barb_sent"] + replies
    score = 10 * replies + 3 * cand["barb_sent"] + turns
    score += min(replies * cand["barb_sent"], 6)          # back-and-forth depth
    category = str(cand["thread"].get("category") or "other").lower()
    if category not in featured_categories:
        score += 4                                        # variety bonus
    cand.update({"replies": replies, "turns": turns, "score": score})
    return cand


# -------------------------------------------------------------- render

def _paras(text):
    return "".join(f"<p>{html.escape(p)}</p>"
                   for p in re.split(r"\n\s*\n", text) if p.strip())


def render_feature(cand, turns, published_date):
    category = str(cand["thread"].get("category") or "other").lower()
    label = CATEGORY_LABELS.get(category, "scam")
    date_human = published_date.strftime("%B ") + str(published_date.day) + published_date.strftime(", %Y")
    closed_human = cand["closed_at"].strftime("%B ") + str(cand["closed_at"].day) + cand["closed_at"].strftime(", %Y")
    anchor = "feature-" + published_date.strftime("%Y-%m-%d")
    out = [f'<section class="contact-card fx-feature" id="{anchor}" aria-label="Featured exchange">',
           f' <span class="contact-card-label">Featured exchange · {date_human}</span>',
           f' <h3>The {label} lure</h3>',
           (f' <p class="fx-picked">How this was picked: the pipeline&rsquo;s scorer chose this '
            f'thread on its own from the closed ones — {cand["turns"]} messages, '
            f'{cand["replies"]} of them from the sender. The conversation ended {closed_human}, '
            f'and the required week passed before publication. Addresses are anonymized and '
            f'links are shown as plain text.</p>')]
    for role, text in turns:
        if role == "barb":
            out.append(f' <div class="fx-turn fx-barb"><p class="fx-who">Barb</p>{_paras(text)}</div>')
        else:
            out.append(f' <div class="fx-turn fx-them"><p class="fx-who">The sender</p>{_paras(text)}</div>')
    out.append('</section>')
    return "\n".join(out)


REGION_CURRENT = ("<!-- FEATURED-EXCHANGE-CURRENT:START -->", "<!-- FEATURED-EXCHANGE-CURRENT:END -->")
REGION_ARCHIVE = ("<!-- FEATURED-EXCHANGE-ARCHIVE:START -->", "<!-- FEATURED-EXCHANGE-ARCHIVE:END -->")


def _region(page, markers):
    start = page.index(markers[0]) + len(markers[0])
    end = page.index(markers[1])
    return page[start:end]


def _set_region(page, markers, content):
    start = page.index(markers[0]) + len(markers[0])
    end = page.index(markers[1])
    return page[:start] + "\n" + content + "\n" + page[end:]


def publish(feature_html, published_date):
    """Render the feature into the site clone, rebuild the index, push."""
    if not os.path.isdir(os.path.join(SITE_CLONE, ".git")):
        run(["git", "clone", "git@github.com:avanek737383-star/andrew-van-ek-portfolio.git", SITE_CLONE])
        run(["git", "-C", SITE_CLONE, "config", "user.name", "Featured Exchange (automated)"])
        run(["git", "-C", SITE_CLONE, "config", "user.email", "avanek2005@gmail.com"])
    run(["git", "-C", SITE_CLONE, "fetch", "origin"])
    run(["git", "-C", SITE_CLONE, "reset", "--hard", "origin/master"])
    page_path = os.path.join(SITE_CLONE, PAGE_NAME)
    with open(page_path) as f:
        page = f.read()
    current = _region(page, REGION_CURRENT)
    archive = _region(page, REGION_ARCHIVE)
    if 'id="feature-' in current:
        # Retire the outgoing feature into the archive, newest first.
        archive = "\n" + current.strip() + "\n" + archive.replace(
            "<p>No past features yet — the archive begins with the second story.</p>", "").strip() + "\n"
    page = _set_region(page, REGION_CURRENT, feature_html)
    page = _set_region(page, REGION_ARCHIVE, archive.strip())
    with open(page_path, "w") as f:
        f.write(page)
    run(["python3", "scripts/build-search-index.py"], cwd=SITE_CLONE)
    run(["git", "-C", SITE_CLONE, "add", PAGE_NAME, "data/search-index.json"])
    run(["git", "-C", SITE_CLONE, "commit", "-m",
         f"Featured Exchange: publish the {published_date.strftime('%B ')}"
         f"{published_date.day}, {published_date.year} feature (automatic selection)"])
    run(["git", "-C", SITE_CLONE, "push", "origin", "HEAD:master"])


def run(cmd, cwd=None):
    log("$ " + " ".join(cmd))
    done = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=300)
    if done.returncode != 0:
        raise RuntimeError(f"command failed ({done.returncode}): {' '.join(cmd)}\n{done.stdout}\n{done.stderr}")
    return done.stdout


def write_notice_flag(published_dt):
    flag = {"id": "feature-" + published_dt.strftime("%Y-%m-%d"),
            "url": PAGE_URL,
            "published_at": published_dt.timestamp(),
            "notified": []}
    tmp = NOTICE_FLAG + ".tmp"
    with open(tmp, "w") as f:
        json.dump(flag, f, indent=2)
    os.replace(tmp, NOTICE_FLAG)
    log(f"pending-notice flag written: {flag['id']}")


# ----------------------------------------------------------------- main

def main():
    now = datetime.datetime.now(datetime.timezone.utc)
    with open(BARB_STATE) as f:
        barb = json.load(f)
    pipe = load_pipe_state()
    featured_ids = {entry["thread_id"] for entry in pipe.get("featured", [])}
    featured_categories = {str(e.get("category") or "other").lower()
                           for e in pipe.get("featured", [])}

    eligible = find_eligible(barb, featured_ids, now)
    log(f"eligible closed threads: {len(eligible)}")
    result = {"at": now.isoformat(), "dry_run": DRY_RUN,
              "eligible": len(eligible), "published": None}

    if not eligible:
        log("nothing eligible — page keeps its current state; no changes made")
        if not DRY_RUN:
            pipe["last_run"] = result
            save_pipe_state(pipe)
        return 0

    token = access_token()
    my_address = barb_address(token)
    scored = []
    for cand in eligible:
        thread = cand["thread"]
        since = (parse_ts(thread.get("first_seen")) or now).timestamp()
        msgs = fetch_scammer_messages(token, str(thread.get("lead_email") or ""), since)
        msgs = [m for m in msgs if m["thread_id"] != cand["thread_id"]]
        cand["_scammer_msgs"] = msgs
        scored.append(score_candidate(cand, msgs, featured_categories))
    scored.sort(key=lambda c: (-c["score"], c["closed_at"]))
    for cand in scored:
        log(f"  candidate {cand['thread_id']}: score={cand['score']} "
            f"replies={cand['replies']} barb_sent={cand['barb_sent']} "
            f"closed={cand['closed_at'].date()} ({cand['closure_kind']})")
    pick = scored[0]
    if pick["replies"] < 1:
        log("top candidate has no scammer replies — a monologue is not an "
            "exchange; publishing nothing this week")
        if not DRY_RUN:
            pipe["last_run"] = result
            save_pipe_state(pipe)
        return 0

    # Rebuild the conversation in time order.
    thread = pick["thread"]
    turns = []
    thread_detail = gmail_get(token, f"/threads/{pick['thread_id']}")
    lure_text = ""
    for msg in thread_detail.get("messages") or []:
        lure_text = _forwarded_lure_body(_part_text(msg.get("payload") or {}))
        if lure_text:
            break
    if lure_text:
        turns.append(((parse_ts(thread.get("first_seen")) or now).timestamp(), "them", lure_text))
    for d in thread.get("drafts", []):
        if d.get("sent"):
            turns.append(((parse_ts(d.get("at")) or now).timestamp(), "barb", d.get("body") or ""))
    for m in pick["_scammer_msgs"]:
        turns.append((m["at"], "them", m["text"]))
    turns.sort(key=lambda x: x[0])
    scammer_email = str(thread.get("lead_email") or "").lower()
    clean_turns = [(role, sanitize_text(text, my_address, scammer_email))
                   for _, role, text in turns]
    clean_turns = [(role, text) for role, text in clean_turns if text]
    if len(clean_turns) < 2:
        log("sanitized exchange collapsed below two turns — publishing nothing")
        if not DRY_RUN:
            pipe["last_run"] = result
            save_pipe_state(pipe)
        return 0

    published_date = datetime.datetime.now(ZoneInfo("America/Detroit")).date()
    pub_dt = datetime.datetime.combine(published_date, datetime.time(),
                                       tzinfo=datetime.timezone.utc)
    fragment = render_feature(pick, clean_turns, pub_dt)
    problems = gate_check(fragment, my_address, scammer_email)
    if problems:
        log("SANITIZER GATE FAILED — feature waits: " + "; ".join(problems))
        if not DRY_RUN:
            result["gate_failures"] = problems
            pipe["last_run"] = result
            save_pipe_state(pipe)
        return 0
    log("sanitizer gate: PASS")
    log("---- sanitized feature fragment ----")
    log(fragment)
    log("------------------------------------")

    if DRY_RUN:
        log("dry-run: would publish the fragment above, push the site, "
            "and set the digest pending-notice flag. No changes made.")
        return 0

    publish(fragment, pub_dt)
    write_notice_flag(datetime.datetime.now(datetime.timezone.utc))
    pipe.setdefault("featured", []).append({
        "thread_id": pick["thread_id"],
        "category": str(thread.get("category") or "other").lower(),
        "closed_at": pick["closed_at"].isoformat(),
        "closure_kind": pick["closure_kind"],
        "score": pick["score"],
        "replies": pick["replies"],
        "barb_sent": pick["barb_sent"],
        "published_at": now.isoformat(),
    })
    result["published"] = pick["thread_id"]
    pipe["last_run"] = result
    save_pipe_state(pipe)
    log(f"published feature from thread {pick['thread_id']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
