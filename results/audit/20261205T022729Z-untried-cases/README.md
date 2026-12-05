# The checklists' untried cases

Evidence for the cases the final audits had not tried, run on 2026-12-05 after both teammates asked for every "Not tried" in the checklists to be tested. Every test and its result: [final-audit-results.md](../final-audit-results.md), section "The untried cases".

| File | What it is |
|---|---|
| `results.json`, `console.log` | the main script (`scripts/gap_tests.py`): 128 checks by signed-in demo accounts, each with the documented expectation, the answer, and a first automatic comparison ("as expected", "DIFFERENT", or "judge" where a person decides) |
| `s7-retest.log` | sign-in and sign-up sharing the 20 a minute, rerun inside one clock minute (`scripts/s7_retest.py`); the main run crossed a minute boundary, so its S7 line is not a result |
| `s1-blocklist.log` | a 15-character password from the application's own blocklist on set-password (`scripts/s1_blocklist.py`) |
| `xss-ids.json` | the IDs of the attack-text records the screen checks used (no secrets) |
| `xss-screens.json`, `xss-screens-2.json`, `screens/` | the screen checks (`scripts/xss_screens.cjs`, then `xss_screens2.cjs` for the three screens where the text appears only once an item is opened), with a screenshot of each screen |

**How the scripts work:** they sign in through nginx with the Origin header and the CSRF token, as the pages do, and read the demo password from the backend's `.env`; no password, cookie, CSRF token, or link token is printed or saved. They read IDs and check results in the local database (`docker exec ... mysql`), and use it for setup only in two places: setting `time_off.required_approvals` to 2 for the two-reviewer case (removed afterwards), and moving a setup link's expiry into the past for the expired-link case. Every record they made was cancelled, deactivated, or archived at the end (`scripts/xss_cleanup.py` for the screen records). They are kept as run, with paths for the machine they ran on; ruff formatting and three style fixes were applied afterwards, without changing what they do.

**Problems along the way:** the first two attempts stopped before testing anything (the demo walk-through had sent up the request the script looked for, and Python's cookie jar would not send the `Secure` session cookie over http, so every request answered 401); neither changed any data. In the first screen pass, three screens did not show the text because it appears only after an item is opened, and one click hit the People filter instead of the shift; the second pass opened each item.
