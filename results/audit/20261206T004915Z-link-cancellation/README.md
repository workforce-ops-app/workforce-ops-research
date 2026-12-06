# Link cancellation (findings F5 and F6)

Reproduction of two findings reported from the inside runtime testing on 2026-12-03, whose original evidence was not committed to this repository. Both were confirmed on 2026-12-05 by reading the code at the audited backend commit `d22e23f` and by the automated reproduction in this folder. Every result: [final-audit-results.md](../final-audit-results.md).

| File | What it is |
|---|---|
| `scripts/test_link_cancellation.py` | two tests that go through the real app (sessions, CSRF check, company filter, `authorize()`) with the backend's own security test fixtures (`tests/security/test_password_links.py`), on an in-memory database. Each asserts the vulnerable behaviour, so a pass means the finding is reproduced |
| `pytest-output.txt` | the run: backend commit, the size of the authentication code's diff against the audited commit, and the test results (local paths replaced with `<workspace>`) |

- **Commit tested:** backend `7a5c308` (the `final-report` tag at the time). The authentication code (`app/auth/`, `app/modules/org/people.py`, `app/modules/sessions/`, `app/modules/password_links/`) is identical to the audited `d22e23f`: `git diff --stat d22e23f 7a5c308` over those paths is empty.
- **F5 (`test_sec001_...`):** an owner makes a reset link for Ana, then deactivates and reactivates her. While she is deactivated the link answers 400; after reactivation it answers 204 and its holder can sign in as Ana. `deactivate()` says unused links are cancelled, but neither it nor `reactivate()` deletes them; `redeem()` refuses only while the person is deactivated.
- **F6 (`test_sec002_...`):** an owner makes a reset link for Ana, then Ana changes her own password. The old link still answers 204, replaces her new password, and her own password stops working. `change_password()` ends sessions but leaves the person's links.
