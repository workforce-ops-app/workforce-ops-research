# Final audits: every test and its result

**In short:** on 2026-12-03 and 2026-12-04 we attacked one local copy of the application from three sides: as an outsider with no account (P1), as a malicious employee (P2), and as a compromised manager or administrator (P3), then checked the screens against ASVS and typed attack text into every field. The scripted tools found no high or medium risk. Of the 103 rows of hand tests and screen checks below, 93 passed, and **six weaknesses were found, two of them high**: a forged `X-Forwarded-For` header is believed (medium), old setup and reset links keep working after a reactivation or a password change (two highs, F5 and F6, confirmed on 2026-12-05), there is no limit on open time-off requests (low), and nginx shows its version and sends no cross-origin isolation headers (two lows). No test reached another company's data, and apart from F5 and F6 (which act through a previously issued link) none let anyone act beyond their permissions. On 2026-12-05 we also ran every case the checklists still marked "Not tried" (about 140 more checks, below): all held, with no new finding.

- **Status:** testing finished 2026-12-04, and the untried cases on 2026-12-05. Both teammates accepted the untried cases' results on 2026-12-05; the rest go into the checklists through their review (backend #238, frontend #140) ([decision 0030](https://github.com/workforce-ops-app/.github/blob/main/docs/decisions/0030-security-study-method.md))
- **Related:** #26 (this record), the checklists in the code repositories (backend `docs/security/audit-internal.md` and `audit-external.md`, frontend `docs/security/audit-final.md`), backend [threat model](https://github.com/workforce-ops-app/workforce-ops-backend/blob/main/docs/security/threat-model.md) (the row IDs below are its threat IDs)

## Scope

| Item | Value |
|---|---|
| Backend | `d22e23f` (`review/integration`, 2026-12-03) |
| Frontend | `36e90f1` (`review/integration`, 2026-12-03) |
| Database | wiped, migrated to 0017, seeded with the two demo companies (Northwind Cafe and Summit Diner) |
| Target | `http://localhost:8080`, development settings, rate limits and detection on |
| Tools | OWASP ZAP (pinned digest, `audit/run_zap.sh`), sqlmap 1.10.11, `audit/check_signed_out.py`, Burp Suite Community (Proxy, Repeater, Intruder, Comparer), the browser's developer tools |
| Who | both teammates, on the whole application |

**Results:** **Pass** (the protection held, and the evidence shows it); **Finding** (it did not); **Expected** (odd but documented behavior, with the document named); **False alarm** (a tool alert that is wrong); **Observation** (worth recording, not a weakness); **N/A** (does not apply).

**Severity** (as in the midterm audit): **high**, an attacker gets in, reads other data, or stops the service; **medium**, a protection is weakened but still holds in part; **low**, information or hardening with no direct way in.

## The six findings

| # | Finding | Profiles who can use it | Threat | Severity | Component | Found by |
|---|---|---|---|---|---|---|
| F1 | **A forged `X-Forwarded-For` header is believed.** nginx appends to the header (`proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for`, frontend `nginx/nginx.conf:79`) and the Docker gateway that nginx's requests come from is inside the trusted range (`FORWARDED_ALLOW_IPS=172.30.250.128/25`, backend `docker-compose.yml:80`), so uvicorn takes the address the sender wrote. Security events recorded `203.0.113.99`, a made-up address. The per-address limits read the same value (`client_address()` in backend `app/auth/limits.py` and `app/modules/security/layer.py`), so by the code they count the forged address too; the per-account lockout is not affected | P1, P2, P3 | S6 (also R1, D1) | medium | deployment (nginx and proxy settings) | Burp, P2 hand test; code reading |
| F2 | **No limit on open time-off requests.** Twenty single-day requests in a row were all accepted; Ben ended with 26 open requests waiting on his managers | P2 (and anyone with an account) | D7 | low | time off | Burp Intruder, P2 |
| F3 | **nginx shows its version** in every `Server` header and on its own error pages (`nginx/1.31.10`), telling an attacker which known bugs to look up. Fix: `server_tokens off;` | P1 | I5 | low | deployment (nginx) | ZAP baseline and API scans |
| F4 | **No Cross-Origin-Opener-Policy or Cross-Origin-Resource-Policy headers.** COOP stops a page in another tab reaching into ours; CORP stops other sites embedding our files. (COEP is not needed: the app uses none of the features it protects) | P1 | I5, S4 (hardening) | low | deployment (nginx) | ZAP baseline |
| F5 | **Old setup and reset links work again after a deactivated person is reactivated.** `deactivate()` says the person's unused links are cancelled, but neither it nor `reactivate()` deletes them (backend `app/modules/org/people.py`); `redeem()` refuses a link only while the person is deactivated (`app/auth/links.py`). After reactivation, within the link's 48 hours, whoever holds an old link sets the password and signs in | P1, P2, P3 (anyone holding a previously issued, unused link, including the administrator who made it) | S5 | high | authentication (password links) | inside runtime testing 2026-12-03 (original evidence not committed to this repository); confirmed 2026-12-05 by code review and [`20261206T004915Z-link-cancellation`](20261206T004915Z-link-cancellation/README.md) |
| F6 | **An old reset link still works after the person changes their own password.** `change_password()` ends every session but leaves the person's unused links (backend `app/auth/reauth.py`), so a link made before the change replaces the new password, and the person's own password stops working | P1, P2, P3 (as F5) | S5 | high | authentication (password links) | as F5 |

None reaches another company's data. F1 to F4 do not act without permission; F5 and F6 do, through a previously issued link, but the application is not deployed anywhere, so all six are filed as public issues rather than private advisories: F1 [workforce-ops-frontend#141](https://github.com/workforce-ops-app/workforce-ops-frontend/issues/141), F2 [workforce-ops-backend#239](https://github.com/workforce-ops-app/workforce-ops-backend/issues/239), F3 [workforce-ops-frontend#142](https://github.com/workforce-ops-app/workforce-ops-frontend/issues/142), F4 [workforce-ops-frontend#143](https://github.com/workforce-ops-app/workforce-ops-frontend/issues/143), F5 [workforce-ops-backend#244](https://github.com/workforce-ops-app/workforce-ops-backend/issues/244), F6 [workforce-ops-backend#245](https://github.com/workforce-ops-app/workforce-ops-backend/issues/245).

## Observations (not weaknesses)

| What | Where it showed | Why it is not a finding |
|---|---|---|
| Detection misses SQL keywords split by comments (`UN/**/ION SEL/**/ECT`) | P2 R4 | Detection only records; queries use bound parameters (T1 passed). Input for RQ1 |
| Detection did not record attack text in the sign-in body or in a 404 path | sqlmap run (about 2,000 sign-in requests), P1 T7 and R4 | Both by design (backend `docs/features/detection.md`): sign-in is a credential route, skipped entirely so a password can never enter detection (DE3), and a path that matches no route has no path values to read. An earlier note said the announcement title was missed too; the database shows it was recorded (`XSS-02` on `body.title`, in the same request as the body's three events) |
| A link token's last character has four accepted spellings | P1 S5 | The token is 32 random bytes in 43 base64url characters; the last character's 2 low bits are padding that decoding drops (`app/auth/sessions.py:100`). No strength is lost |
| Signing out leaves no `auth.signed_out` audit entry (signing in does) | P2 R1 | The session ends on the server (later requests 401); whether sign-out should be audited is a design question |
| A successful password re-entry is not audited (a failed one is, `auth.reauth_failed`) | P3 R1 | As documented in backend `authentication.md` |
| Pressing Back after signing out flashed the previous page's frame for an instant, with no readable text, before the redirect to sign-in | P2 I6 | The browser's back/forward cache; nothing personal shown, no cookie or storage left |
| Sign-up with a taken email answers "This email can't be used." (409) | P1 I3 | The same in any letter case; the docs accept that sign-up reveals taken emails as little as it can. To confirm the wording in review |
| The checklist row I9 expects 404 for a reader who does not manage an announcement; the app answers 403 | P3 I9 | `announcements.md` documents 403 there (404 only for someone who cannot read it): the checklist row is wrong, not the app |

## Step 2: the scripted tools (2026-12-03)

| Run folder | Tool | Result |
|---|---|---|
| `20261203T171136Z-signed-out` | `check_signed_out.py` | all 78 operations that need a session answered 401 with none; the other 4 of 82 are public on purpose (health, sign-in, sign-up, redeem). **Pass** |
| `20261203T173055Z-zap-baseline` | ZAP baseline (pages) | 0 failures, 7 warnings, 61 passes: F3 and F4, the rest false alarms or expected (below) |
| `20261203T173250Z-zap-api` | ZAP API scan, no Origin header | 3 low and 4 informational alerts |
| `20261203T173440Z-zap-api` | ZAP API scan, with the Origin header | the same 3 low and 4 informational alerts, 117 passes: getting past the forged-request check exposed nothing new |
| `20261203T204535Z-sqlmap` | sqlmap, sign-in and redeem | none of the 4 fields injectable (two first hits dropped by sqlmap's own check; a timing test confirmed the PostgreSQL one false). **Pass** |
| `20261203T173702Z-sqlmap-invalid` | sqlmap, broken first run (kept as a record) | every request refused 403 by the Origin check (a script bug, see "Problems with the tools") |
| `20261203T201648Z-sqlmap-signin-skipped` | sqlmap, sign-in skipped (kept as a record) | redeem not injectable; sign-in skipped at the first 401 |

ZAP alerts judged not to be findings: "Absence of Anti-CSRF Tokens" (false alarm: the token travels in a header from JavaScript, the cookie is `SameSite=Strict`, and the Origin is checked), "Unexpected Content-Type" (false alarm: nginx's own redirect and 404 pages), "Suspicious Comments" (false alarm: ordinary words in code comments, checked), "Sensitive Information in URL" (false alarm: record IDs, never tokens), "Client Error response code", "Authentication Request Identified", and the caching notes (expected).

## Inside audit, P2: the malicious employee (Ben, Kitchen)

Run as Ben with Burp's browser, Repeater and Intruder, 2026-12-03 evening to 2026-12-04 02:30 UTC.

| Threat | What we tried | Result |
|---|---|---|
| I2 | Front of House people list, Front of House shifts, a coworker's record (Cara), Cara's time-off request | 403, 200 with no rows (lists are filtered by scope), 403, 403. **Pass** |
| T3, I3 | A Summit person, a Summit request, a Summit announcement; a made-up ID | 404 each; the Summit person and the made-up ID gave identical answers (status, length, body). **Pass** |
| T2 | Time-off request with extra `employee_id`, `status: "approved"`, `company_id`, `approval_request_id` | 422 "Extra inputs are not permitted", nothing created. **Pass** |
| E5 | Approving his own request on both endpoints; approving it while choosing his own offer | 403; 409 (time off is decided only on its own endpoint); 403, schedule unchanged. **Pass** |
| E1 | Giving himself Administrator, a reporting line over Cara, owner | 403 each. **Pass** |
| E8 | Admin actions sent directly: create a shift, a role, a person; deactivate Cara | 403 each, nothing changed. **Pass** |
| T6, D2 | `limit` of 100000, -1, 1e309; a 600-character reason; a reason nested 500 arrays deep | 422 each, quickly. **Pass** |
| T1 | Reason `x' OR '1'='1'; DROP TABLE users;--` | stored as plain text; detection recorded SQLI-01, SQLI-03. **Pass** |
| I7 | Reason `{0.__class__} %s%s%s%n ${7*7} {{7*7}}` | stored unchanged, never evaluated (no "49"). **Pass** |
| R3 | Reason with `\r\n` and a fake JSON log line | the reason is never written to the API log; no forged line. **Pass** |
| T5 | Reason `<img src=x onerror=alert(document.cookie)>`, opened by Ana | shown exactly as typed, nothing ran. **Pass** |
| T7 | Marcus opens the Security page with Ben's detections | excerpts shown as text. **Pass** |
| R1 | Ask for time off, cancel, answer an offer | each audited with Ben as the actor. **Pass** (sign-out not audited: observation) |
| S5 | Setup and reset links for Cara | 403, 403; a used reset link answered 400 the second time and ended Cara's other session. **Pass** (old links after a reactivation or a password change: **Findings F5, F6**) |
| **S6** | `X-Forwarded-For: 203.0.113.99` on a request | security events recorded `203.0.113.99`. **Finding F1** |
| I1 | Summit department in the shifts filter; the announcements list | nothing from Summit. **Pass** |
| I10 | Reading Cara's request as a coworker who was asked | only his own offer; no reason, reviewers or decisions. **Pass** |
| T8 | Offering a shift that overlaps his own; swapping with Cara's own shift; offering on a Summit request | 409, 409, 404. **Pass** |
| I6 | Back after signing out; browser storage | redirected to sign-in, nothing personal, storage empty. **Pass** (observation on the flash) |
| I11 | Kitchen schedule: what coworkers' roles reveal | role names only, no IDs, permissions or scopes. **Expected** (decision 0038) |
| I9 | An announcement for Front of House only (posted by Priya): reading it, its read list, the list | 404, 404, not listed. **Pass** |
| D5 | 40 attack-looking requests in about a minute (Intruder) | at most 20 events a minute, then one summary row. **Pass** |
| R4 | The same SQL injection plain, mixed case, comment-split, double-encoded | three recorded; the comment-split one missed. **Observation** |
| **D7** | 20 single-day time-off requests in a row (Intruder) | all 20 accepted, 26 open in total. **Finding F2** |

## Inside audit, P3: the compromised manager or administrator

Run as Marcus (Administrator), Ana (Kitchen manager), Felix (Weekend Crew team manager), Sofia (Administrator, below Marcus) and Olivia (owner), each signed in from their own Repeater tab, 2026-12-04 02:30 to 04:20 UTC.

| Threat | What we tried | Result |
|---|---|---|
| T3 | Marcus edits a Summit shift, ends a Summit reporting line, approves a Summit request | 404 each. **Pass** |
| T4 | Looking for any endpoint that edits or deletes audit entries; verifying the chain | none exists; the chain verifies. **Pass** |
| I2 | Ana reads a Front of House request and people list; Felix reads the Kitchen week and Diego's request | 403 and no rows; only his team's people, 403. **Pass** |
| E1 | Ana gives herself Administrator, puts herself above Priya (a peer), widens the Manager role | 403 each. **Pass** |
| E9 | Ana edits the Manager role Priya holds; Sofia renames the Administrator role Marcus holds | 403, 403. **Pass** |
| E11 | Ana and Felix: the audiences offered for posting, and posting wider than allowed | only their own department or team offered; 403. **Pass** |
| E3 | Sofia sends a reset link to, deactivates, and signs out Marcus (above her); Ana deactivates Priya | 403 each. **Pass** |
| E4 | Sofia adds a line above Marcus (a loop); Ana ends the Priya over Diego line | 403, 403. **Pass** |
| E6 | Marcus makes himself owner and removes Olivia; Olivia removes herself as the only owner, adds Marcus, removes him again | 403, 403; 409 (the last owner stays); added; removed at once, as `authorization.md` describes. **Pass** |
| E7 | Weakening settings: no API exists for company-wide security settings; a department setting below the company's value and past its limit | 422, 422. **Pass** |
| E2, E5 | Marcus gives Ana Administrator (his own level): asked for his password, then waited for Olivia's approval; Marcus approves it himself | 403 `reauth-required`, then 202 pending with Olivia as reviewer; 403. Ana approves her own time off on both endpoints: 403, 409. **Pass** |
| I9 | Felix reads the read list of a Kitchen-wide announcement; Ana reads one outside her audience | 403 (documented: the checklist row is wrong); 404. **Pass** |
| I10 | Felix reads Cara's request (he manages her) | the reason and every offer. **Pass** |
| I3 | Ana: a Summit person and a made-up ID; Marcus: creating a person with a taken email in two letter cases | identical 404s; the same 409 both times. **Pass** |
| D3 | Deleting a person or a shift; archiving Kitchen while it has an active team | 405, 405, 409; no delete endpoint exists for people, shifts, requests or audit entries. **Pass** |
| R1 | Felix edits a shift, Marcus creates and archives a role, Ana approves time off | each audited naming them; archiving asked for the password again. **Pass** |
| R2 | Marcus creates and archives a role, creates and deactivates a person | earlier entries untouched; the chain verifies before and after. **Pass** |
| I1 | Marcus and Ana: lists filtered by Summit department, Summit people, and a cursor made from a Summit ID | 404, empty, 404, 404, 422. **Pass** |
| E12 | Felix approves Cara's request choosing a swap that moves Ana's shift (outside his `schedule.edit`), then choosing his own answer | 403, 403; nothing moved. **Pass** |
| T5 | Ana posts an announcement and Felix writes a shift note and two denial comments, all with attack text; viewed as Ben | shown exactly as typed, only `**bold**` rendered, nothing ran. **Pass** |
| Concurrency | Two approvals of the same request sent at the same moment (Burp "send group in parallel") | one 200, one 409; one approval recorded; no 500. **Pass** |

## Outside audit, P1: no account (2026-12-04)

| Threat | What we tried | Result |
|---|---|---|
| S1, I3 | 25 wrong passwords for one account (Intruder), then the right password | the same 401 answer for every attempt, locked or not; the right password refused while locked. **Pass** |
| S1, D1 | Sign-in sent quickly by hand from one address | 429 after 20 in a minute, `Retry-After: 22`. **Pass** (Burp Community's Intruder is too slow to reach the limit) |
| D1 | The right password after the 15-minute lock | signed in: the lock ends by itself. **Pass** |
| S1 | Sign-up with a blocklisted password, and one containing the company's name | 422, 422. **Pass** |
| I3, S7 | Sign-up with a taken email in two letter cases | the same 409 both times. **Pass** (observation on the wording) |
| I4 | Sign-up with extra `company_id`, `role`, `password_hash`; cut-off JSON; a wrong content type; `PUT` on sign-in | 422, 422, 422, 405; no stack trace or path. **Pass** |
| D6 | A 6th sign-up from one address in an hour | 429. **Pass** |
| S2 | The cookie after sign-in; `document.cookie` | `__Host-session`, `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`; not readable from JavaScript. **Pass** |
| S3 | Sign-in carrying a made-up cookie, then one carrying a real old cookie | a new cookie both times; the made-up one never works. **Pass** |
| S4 | No Origin; a foreign Origin; no CSRF token; another session's token; a page on another origin (form and `fetch`) | 403 each; the form 403, the `fetch` stopped by the browser; the correct request 204. **Pass** |
| S5 | A changed middle character in a reset link; the link used twice; the token in URLs and `Referer` | 400; 204 then 400; the token never left the browser. **Pass** (observation on the last character) |
| S6 | | **Finding F1** (from P2; the same cause) |
| T1 | sqlmap and ZAP (step 2), quotes in every field by hand | not injectable. **Pass** |
| T3, I1 | Every company route signed out (step 2) | 401. **Pass** |
| T6 | `limit` of 1e309, 2^53 + 1, -1, 0, signed out and signed in | 401 signed out; 422 signed in; never 500. **Pass** |
| T7 | Attack text in a sign-in email and a URL path; the Security page | not recorded signed out (platform events have no screen yet: expected); the page shows earlier excerpts as text. **Pass** |
| R3 | Line breaks and a fake JSON entry in a sign-in email and a path; read the API log | each entry one line; the email is never logged; the path stays percent-encoded. **Pass** |
| R4 | SQL injection in mixed case and double-encoded, signed out | both recorded. **Observation** (with the misses above) |
| I3 | An unknown email and a known one with a wrong password | the same 401 body (163 bytes). **Pass** |
| I4 | Malformed requests (above) | **Pass** |
| I5 | `/api/openapi.json` and all 58 served scripts searched for hashes, keys and internal addresses; ZAP | nothing. **Pass** (F3 aside) |
| I6 | Browser storage after use | empty; only the `HttpOnly` cookie. **Pass** |
| I7 | Format strings in sign-in | never evaluated. **Pass** |
| D2, D4 | A 3 MB body, 5,000 extra keys, a 10,000-character value | 413 (refused by nginx), 422, 422; the API stayed responsive. **Pass** |
| D5 | The step 2 runs | summary rows standing for 20,764 events. **Pass** |
| E10 | Covered by the dependency checks and `checksec` (#107) | to confirm the image versions in review |

## Screens audit (frontend, ASVS)

| ID | What we checked | Result |
|---|---|---|
| V3.2.1 | An API address opened in the browser | raw JSON text, not a page. **Pass** |
| V3.2.2 | Code: no `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval` or `new Function`; the XSS pass below | **Pass** |
| V3.3.1 to V3.3.4 | The session cookie (P1 S2) | **Pass** (after sign-up: to confirm) |
| V3.4.1 | HSTS | **Deployment** (no HTTPS copy) |
| V3.4.2 | CORS headers | none on any answer (ZAP). **Pass** |
| V3.4.3 | Every screen with the console open | no CSP violation, no inline script or style. **Pass** |
| V3.4.4, V3.4.5 | `nosniff` and `Referrer-Policy` on every answer; no token in a `Referer` | **Pass** |
| V3.4.6 | Framing three pages from a local file (`audit/frame-test.html`) | all refused. **Pass** |
| V3.5.1 | Forged requests (P1 S4) | **Pass** |
| V3.5.2, V3.5.4 | Not relied on; one application | **N/A** |
| V3.5.3 | HTTP history while using every screen | nothing changes with GET. **Pass** |
| V3.5.5 | Code: no `postMessage` or message listeners | **N/A** |
| V3.7.1 | Plain JavaScript modules, CSS and images only | **Pass** |
| V3.7.2 | Code: every redirect goes to a fixed page of the app | **Pass** |
| V6.2.6, V6.2.7 | Password fields | `type="password"` with `autocomplete`, paste works. **Pass** |
| V8.3.1 | Hidden actions sent directly (P2 E8, P3) | refused by the API. **Pass** |
| V14.3.1 | Back after signing out (P2 I6) | **Pass** |
| V14.3.2 | `Cache-Control` | `no-store` on the API, `no-cache` on pages. **Pass** |
| V14.3.3 | Browser storage | empty. **Pass** |
| V15.3.6 | Code: no merging of untrusted objects; `__proto__` as a role name and in the address bar | nothing changed. **Pass** |

### The XSS pass

Inputs from [`audit/xss-inputs.txt`](../../audit/xss-inputs.txt). A field passes when the text comes back exactly as typed on every screen that shows it, nothing runs, and the console shows no CSP violation. No field failed.

| Screen and field | Input used | Shown on | Result |
|---|---|---|---|
| Sign up: company name, your name | `<img src=x onerror=alert(1)>`, `"><svg onload=alert(1)>` | header, menu, Departments and teams | **Pass** |
| Sign in: email | `"><img src=x onerror=alert(1)>@example.com` | the error message | **Pass** |
| Set your password, My account: password fields | (typed passwords) | nowhere | **Pass** (masked, `type="password"`; never shown back on any screen) |
| People: name | `<img src=x onerror=alert(1)>` | People list, details, the manager's reports | **Pass** |
| People: search | `"><svg onload=alert(1)>` | the filtered list | **Pass** |
| Departments and teams: team name | `"><svg onload=alert(1)>` | Departments and teams | **Pass** |
| Roles: role name | `<img src=x onerror=alert(1)>`, `__proto__` | Roles | **Pass** |
| Department week: Event, Notes | `<img src=x onerror=alert(1)>`, `"><img src=x onerror=alert(1)>` | card, details, My week | **Pass** |
| Time off: reason | `<img src=x onerror=alert(document.cookie)>` and SQL and format-string text | My requests, the reviewer's view | **Pass** |
| Review time off: comments | `<svg onload=alert(1)>`, `"><img src=x onerror=alert(1)>` | the employee's reviewers' comments | **Pass** |
| Announcements: title, body | `<img src=x onerror=alert(1)>`; `**bold** <script>alert(1)</script> "><svg onload=alert(1)> [x](javascript:alert(1))` | Announcements | **Pass** (only bold rendered) |
| Address bar | `?week=<script>alert(1)</script>`, `?department="><svg onload=alert(1)>`, `?week=__proto__`, `#token=<img src=x onerror=alert(1)>` | the pages that read them | **Pass** (ignored or a plain error) |

## The untried cases (2026-12-05)

After the walk-through, both teammates asked for every case the checklists still marked "Not tried" to be tested. They ran on the same local copy: backend `f98eaa0` (the application code of `d22e23f`; only the demo seed differs) and frontend `6021e17` (`36e90f1` plus frontend #136 to #138, which changed the People screen and the time-off list). The data had changed since the audit (rehearsals and the walk-through). Scripts, answers, and screenshots: [`20261205T022729Z-untried-cases`](20261205T022729Z-untried-cases/README.md).

| Row | What we tried | Result |
|---|---|---|
| Endpoints: roles, permissions, owners, security events, audit verify | Ben, Felix and Ana read each | 403 each. **Pass** |
| Endpoints: a person's roles and reporting lines | each reads their own, then another person's | own 200; Ben on Cara, Felix on Diego, Ana on Priya and Diego 403; Felix on Cara 200 (he is directly above her, so in his scope). **Pass** |
| Endpoints: approval requests | Ben, Felix and Ana list "mine" and "to review" | 0 items that do not involve them. **Pass** |
| Endpoints: departments and teams lists | the three read `/departments`, `/departments/mine`, `/teams` | 200, no Summit ID in any answer. **Pass** |
| Endpoints: department settings | Ben and Felix read and change the Kitchen's; Ana reads it | 403, 403; Ana 200. **Pass** |
| Endpoints: department and team changes | the three create, rename, archive, add and remove members (on a department and team made to be targets) | 403 each, nothing changed. **Pass** |
| Endpoints: cancelling an approval request | Marcus's waiting grant cancelled by Ben, Priya (its subject), Olivia (its reviewer), Sofia | 404, 403, 403, 404. **Pass**; Sofia's 404 is **Expected** (`authorization.md`: 404 for anyone not involved) |
| P3 I2, I10 | Priya reads a Kitchen request collecting offers and one waiting for review; lists Ben's requests | 403, 403; no items. **Pass** |
| P3 E3 | Sofia removes Marcus's Administrator role; Ana edits, deactivates, signs out, and makes a reset link for Diego | 403 each. **Pass** |
| P3 E9 | Marcus edits the Owner role | 409 "The Owner role cannot be changed". **Expected** (`authorization.md`: the Owner role answers 409 to every change) |
| P3 E2 | Ana creates a role granting `user.manage`; assigns Administrator to Ben | 403, 403. **Pass** |
| P3 Concurrency | the same role assignment, and the same new owner, sent twice at once from two sessions | 201 and 409, one row; 200 and 409 "already an owner", two owners. **Pass** |
| P3 R2 | Marcus ends a reporting line | every earlier audit entry unchanged (IDs, actions, targets, signatures); the chain verifies (494 entries). **Pass** |
| P3 E12 | two approvals required (set for this test only): Felix approves choosing Cara's cover, then Ana approves choosing nothing | the shift opens and does not go to Cara: only the settling approval's choices apply. **Pass** |
| P2 T2 | a password change with an extra field; an offer naming another coworker as its sender | 422, 422. **Pass** |
| P2 T8 | Ben offers on his own request; Cara offers after a request went up; approving with an offer that a new shift made unworkable | 409, 409 "offers are closed", 409 naming the clash, shift unchanged. **Pass** |
| P2 I10 | Diego (who could work none of its shifts) answers and reads a Kitchen request | 404 on the offer endpoints, 403 on the request. **Pass** |
| P2 E5 | Ella (no manager) asks for time off; approves it herself | it waits for the owner (Olivia); 403. **Pass** |
| P1 S1 | common passwords on set-password: three short ones, and a 15-character one from the application's blocklist | 422 (length rule), 422 "too common". **Pass** |
| P1 S5 | an expired setup link | 400. **Pass** |
| P1 S7 | 19 sign-ins, 1 sign-up, then a sign-in, inside one clock minute | 401 x 19, 409, then 429: sign-ups count toward the 20 a minute. **Pass** (the first try crossed a minute boundary, so it was rerun) |
| P1 D6 | refused sign-ups (a taken email, attack text as the email) | companies, users, departments, and role assignments unchanged. **Pass** |
| P1 T3 | the versions of every ID in the answers | all 78 are UUIDv7. **Pass** |
| Screens: email fields | attack text as the email at sign-up and Add a person | 422 both: it cannot be stored or shown. **Pass** |
| Screens: department name | `"><svg onload=alert(1)>` as a department's name | as typed on Departments and teams, the department picker, a person's home department, and Give a role. **Pass** |
| Screens: the shift's Role field | `"><img src=x onerror=alert(2)>` as the Role | as typed in the shift pop-up and an opened shift on My week (the week's bar shows only the name and time). **Pass** |
| Screens: a person's name | `<img src=x onerror=alert(1)>` as a name | as typed on the week's card and pop-up, Review time off, and Approvals. **Pass** |

On every screen: no dialog, no page error, no CSP violation, and no injected element.

## Not tried, and why

- Another company's setup link: redeeming involves no company (the token alone decides whose password it sets), so **N/A**.
- Which address the per-address limit counts under a forged header (F1): settled by reading the code rather than by a bypass test.
- P4 (platform staff with server or database access): covered by design reviews and the midterm audit, not attacked.

## Problems with the tools

| # | Problem | Effect | Handling |
|---|---|---|---|
| 1 | `run_zap.sh` under Git Bash mangled the `-v` mount path | the first ZAP baseline saved nothing | rerun with `MSYS_NO_PATHCONV=1`; script fix to follow |
| 2 | `run_sqlmap.sh` passed `--headers` twice; sqlmap keeps only the last, dropping `Origin` | the first sqlmap run was refused at the forged-request check and tested nothing | kept as `-sqlmap-invalid`; both headers now in one value |
| 3 | `run_sqlmap.sh` sent `password` to redeem instead of `new_password` | redeem would have answered 422 to everything | fixed |
| 4 | sqlmap stops at the first 401, which sign-in answers to every wrong password | the second run skipped sign-in | kept as `-sqlmap-signin-skipped`; `--ignore-code 401` added |
| 5 | `run.json` read sqlmap's version as an error (`--version` waits for Enter) | wrong version in the first record | fixed |
| 6 | The final sqlmap run's `run.json` was overwritten by a helper script | rewritten by hand from `console.log`; its `note` says so | |
| 7 | After its false PostgreSQL hit, sqlmap's `--batch` mode added PostgreSQL tests beyond `--risk 1` | payloads beyond the intended risk level (nothing could change data) | the script fix can prevent it |
| 8 | Burp Community throttles Intruder | it could not reach the 20-a-minute limit; sent by hand instead | noted |
| 9 | Burp Community keeps its HTTP history only in memory | the 2026-12-04 history (outside audit and the screens audit) was lost before it was saved with "Save items" | those tests rest on the results written down as each test ran; the 2026-12-03 inside history was saved and is in `20261203-burp-internal` |

The machine crashed once during the first ZAP baseline, and a low-memory stop ended the shell running sqlmap (sqlmap itself finished). Tools were then run one at a time.

## Test data left in the local copy

Created by the tests, to archive or remove: a person "Test Person" whose name is an XSS string; a Kitchen team and two roles named with XSS strings and `__proto__`; a junk company from the sign-up test (owner `audit.xss@example.net`); an event and a note on Ben's Friday shift; Ben's 20 open requests from D7 and his attack-text requests; the "audit E5" and "audit concurrency" requests (approved); an archived "Audit R2 role" and a deactivated "Audit R2 person"; Priya's "FOH only: audit I9" announcement and Ana's attack-text announcement.

The untried cases left only inactive records: deactivated people "Audit Link Person", "Audit Link Person 2", "Audit Dept Person", and one named `<img src=x onerror=alert(1)>`; archived departments "Audit target department" and `"><svg onload=alert(1)> Audit dept` and team "Audit target team"; and cancelled requests, shifts, and approvals marked "audit". The local copy is reseeded before the presentation.
