# harold-mail-engine

Private backup of the decoy scam-baiting mail engine that runs on the home
server (NUC, `/root/harold-mail`). The engine triages scam/phishing leads
forwarded to the decoy mailbox, drafts in-character replies, validates them,
and sends under the owner's standing auto-send policy. A companion script
(`featured_exchange.py`) assembles the weekly featured-exchange page.

## Files

- `barb_engine.py` — the engine (poll, draft, validate, send, bounce handling)
- `featured_exchange.py` — weekly featured-exchange assembler
- `dedupe_barbara.py` — lead deduplication utility
- `harold_auth.py`, `harold_gmail_auth.py` — Gmail OAuth helpers

## NOT in this repo (by design)

- `client_secret.json`, `token.json` — Google OAuth credentials; they live
  only on the server. The code reads them at runtime.
- `barb_state.json`, `featured_exchange_state.json` — live operational state
  (case data), plus logs, run reports, and `.bak` backups.

## Naming-rule note

The decoy persona's surname is redacted as `[SURNAME]` throughout this
archive copy, per the owner's rule that the full name never leaves internal
records. The same treatment applies to the owner's phone-number fragments
and street name inside the featured-exchange filter list — they appear as
`<phone-fragment-…>` / `<street-name>` placeholders in this copy.
Production code on the server is unredacted and remains the source
of truth; this repo is a safety copy, not a deploy source.
