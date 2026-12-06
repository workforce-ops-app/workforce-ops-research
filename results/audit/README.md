# Audit results

**In short:** the raw results of the final audits (2026-12-03 and 2026-12-04), one folder per tool run, and [final-audit-results.md](final-audit-results.md), which lists every test we ran and its result. The judgments become final in the checklists of the code repositories once both teammates agree.

| Folder | What it holds |
|---|---|
| `20261203T171136Z-signed-out` | `audit/check_signed_out.py`: every operation once with no session |
| `20261203T173055Z-zap-baseline` | ZAP baseline scan of the pages |
| `20261203T173250Z-zap-api` | ZAP API scan as an outsider meets it (no Origin header) |
| `20261203T173440Z-zap-api` | ZAP API scan with the Origin header |
| `20261203T204535Z-sqlmap` | sqlmap on sign-in and redeem (the valid run; its `run.json` was rewritten by hand, see its note) |
| `20261203T173702Z-sqlmap-invalid` | the first sqlmap run, broken by a script bug, kept as a record |
| `20261203T201648Z-sqlmap-signin-skipped` | the second sqlmap run, which skipped sign-in, kept as a record |
| `20261203-burp-internal` | the inside audit's Burp history (redacted) and the application's own logs exported for the audit window |
| `20261206T004915Z-link-cancellation` | the reproduction of findings F5 and F6 (old links after a reactivation or a password change) |
| `20261205T022729Z-untried-cases` | every case the checklists marked "Not tried", tested on 2026-12-05: scripts, answers, and screenshots |

Each tool folder has a `run.json` with its times and the two commits audited (backend `d22e23f`, frontend `36e90f1`). The files are as the tools wrote them, apart from the redaction of secrets described in each folder's README.
