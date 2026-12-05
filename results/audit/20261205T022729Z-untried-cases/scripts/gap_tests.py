"""The final audits' untried cases, run against the local copy (http://localhost:8080).

Signs in as the demo accounts and sends each request the checklists marked "Not tried",
recording the answer next to the documented expectation. Writes nothing secret: no
password, cookie, CSRF token, or link token is printed or saved. Setup data it makes is
removed or reverted at the end (section Z).

Usage: python gap_tests.py <path to backend .env> <output folder>
"""

import json
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

BASE = "http://localhost:8080"
ORIGIN = BASE
ENV, OUT = Path(sys.argv[1]), Path(sys.argv[2])
OUT.mkdir(parents=True, exist_ok=True)
PASSWORD = next(
    line.split("=", 1)[1].strip().strip('"').strip("'")
    for line in ENV.read_text(encoding="utf-8").splitlines()
    if line.startswith("DEMO_PASSWORD=")
)
RESULTS: list[dict] = []
SEEN_IDS: set[str] = set()


# --- Database (setup, checks, and cleanup only; never the thing under test) -------------
def db(sql: str) -> list[list[str]]:
    run = subprocess.run(
        [
            "docker",
            "exec",
            "-i",
            "workforce-ops-backend-db-1",
            "sh",
            "-c",
            'mysql -N -B -uroot -p"$MYSQL_ROOT_PASSWORD" workforce_ops',
        ],
        input=sql,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if run.returncode != 0:
        raise RuntimeError(run.stderr.strip())
    return [line.split("\t") for line in run.stdout.splitlines() if line]


def uid(hex_id: str) -> str:
    return str(uuid.UUID(hex_id))


def user_id(email: str) -> str:
    return uid(db(f"SELECT HEX(id) FROM users WHERE email='{email}'")[0][0])


# --- HTTP ------------------------------------------------------------------------------
class Client:
    """One signed-in browser: its own cookie jar and CSRF token."""

    def __init__(self, name: str, email: str | None):
        self.name, self.email, self.csrf = name, email, None
        # The session cookie is Secure; browsers send it to localhost over http, but
        # Python's cookie jar does not, so the cookie is carried here by hand.
        self.cookies: dict[str, str] = {}
        if email:
            status, body = self.call("POST", "/api/sessions", {"email": email, "password": PASSWORD})
            if status != 201:
                raise RuntimeError(f"sign-in as {name} failed: {status} {body}")
            self.csrf = body["csrf_token"]

    def call(self, method: str, path: str, body=None, raw: bytes | None = None):
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(BASE + path, data=data, method=method)
        req.add_header("Origin", ORIGIN)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if self.csrf and method != "GET":
            req.add_header("X-CSRF-Token", self.csrf)
        if self.cookies:
            req.add_header("Cookie", "; ".join(f"{k}={v}" for k, v in self.cookies.items()))
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                status, text, headers = resp.status, resp.read().decode(), resp.headers
        except urllib.error.HTTPError as err:
            status, text, headers = err.code, err.read().decode(), err.headers
        for cookie in headers.get_all("Set-Cookie") or []:
            name, _, rest = cookie.partition("=")
            value = rest.split(";", 1)[0]
            if value and "Max-Age=0" not in cookie:
                self.cookies[name.strip()] = value
            else:
                self.cookies.pop(name.strip(), None)
        try:
            parsed = json.loads(text) if text else None
        except json.JSONDecodeError:
            parsed = text[:200]
        collect_ids(parsed)
        return status, parsed

    def act(self, method: str, path: str, body=None):
        """A change that may ask for the password again: re-enter it once and retry."""
        status, parsed = self.call(method, path, body)
        if status == 403 and isinstance(parsed, dict) and "reauth" in str(parsed.get("type", "")):
            self.call("POST", "/api/sessions/current/reauth", {"password": PASSWORD})
            status, parsed = self.call(method, path, body)
        return status, parsed


def collect_ids(value) -> None:
    """Every UUID-looking value in an answer, for the guessable-ID check (T3)."""
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(v, str) and (k == "id" or k.endswith("_id")) and len(v) == 36:
                SEEN_IDS.add(v)
            else:
                collect_ids(v)
    elif isinstance(value, list):
        for v in value:
            collect_ids(v)


def short(parsed) -> str:
    if isinstance(parsed, dict):
        for key in ("detail", "title", "status"):
            if key in parsed and isinstance(parsed[key], str):
                return parsed[key][:140]
        if "items" in parsed:
            return f"{len(parsed['items'])} items"
        return ",".join(list(parsed)[:6])
    return str(parsed)[:140]


def record(row: str, test: str, who: str, expected: set[int] | str, status: int, parsed, note: str = ""):
    ok = status in expected if isinstance(expected, set) else None
    RESULTS.append(
        {
            "row": row,
            "test": test,
            "who": who,
            "expected": sorted(expected) if isinstance(expected, set) else expected,
            "status": status,
            "answer": short(parsed),
            "note": note,
            "auto": "as expected" if ok else ("DIFFERENT" if ok is False else "judge"),
        }
    )
    mark = "ok " if ok else ("XX " if ok is False else "?? ")
    print(f"{mark}{row:<14} {who:<7} {status} {test} :: {short(parsed)} {note}")


def check(row, test, client, method, path, expected, body=None, act=False, note=""):
    status, parsed = (client.act if act else client.call)(method, path, body)
    record(row, test, client.name, expected, status, parsed, note)
    return status, parsed


REFUSED = {403, 404}
FORBIDDEN = {403}

# --- IDs ---------------------------------------------------------------------------------
NW = uid(db("SELECT HEX(id) FROM companies WHERE name='Northwind Cafe'")[0][0])
NW_HEX = NW.replace("-", "")


def dept(name, company="Northwind Cafe"):
    return uid(
        db(
            f"SELECT HEX(d.id) FROM departments d JOIN companies c ON c.id=d.company_id WHERE c.name='{company}' AND d.name='{name}'"
        )[0][0]
    )


def team(name):
    return uid(db(f"SELECT HEX(id) FROM teams WHERE name='{name}' AND company_id=UNHEX('{NW_HEX}')")[0][0])


def role(name, company_hex=NW_HEX):
    return uid(
        db(f"SELECT HEX(id) FROM roles WHERE name='{name}' AND company_id=UNHEX('{company_hex}')")[0][0]
    )


KITCHEN, FOH, OFFICE = dept("Kitchen"), dept("Front of House"), dept("Office")
WEEKEND, MORNING = team("Weekend Crew"), team("Morning Prep")
SUMMIT_IDS = {
    uid(r[0])
    for r in db(
        "SELECT HEX(d.id) FROM departments d JOIN companies c ON c.id=d.company_id WHERE c.name='Summit Outfitters' UNION SELECT HEX(t.id) FROM teams t JOIN companies c ON c.id=t.company_id WHERE c.name='Summit Outfitters'"
    )
}
U = {
    n: user_id(f"{n}@example.com")
    for n in [
        "ben.okafor",
        "felix.grant",
        "ana.diaz",
        "priya.shah",
        "diego.ruiz",
        "cara.lund",
        "sofia.reyes",
        "marcus.lee",
        "olivia.hart",
        "ella.novak",
    ]
}
ROLE = {n: role(n) for n in ["Administrator", "Manager", "Owner", "Employee"]}
MARCUS_ADMIN = uid(
    db(
        f"SELECT HEX(id) FROM role_assignments WHERE user_id=UNHEX('{U['marcus.lee'].replace('-', '')}') AND role_id=UNHEX('{ROLE['Administrator'].replace('-', '')}')"
    )[0][0]
)
# A request still collecting offers, with a scheduled shift on its days (whoever asked).
_OVERLAP = (
    "SELECT HEX(t.id), HEX(s.id) FROM time_off_requests t JOIN shifts s ON s.employee_id=t.employee_id "
    "AND s.status='scheduled' AND s.starts_at < DATE_ADD(t.last_day, INTERVAL 2 DAY) AND s.ends_at > DATE_SUB(t.first_day, INTERVAL 1 DAY) "
    "JOIN departments d ON d.id=s.department_id AND d.name='Kitchen' "
    f"WHERE t.company_id=UNHEX('{NW_HEX}') AND t.status='{{}}' ORDER BY t.first_day LIMIT 1"
)
_c = db(_OVERLAP.format("collecting"))[0]
COLLECTING, COLLECTING_SHIFT = uid(_c[0]), uid(_c[1])
_p = db(_OVERLAP.format("pending"))[0]
PENDING, PENDING_SHIFT = uid(_p[0]), uid(_p[1])

CLEANUP: list = []  # (description, function), run in reverse at the end


def main() -> None:
    print("signing in")
    c = {}
    for short_name, email in [
        ("ben", "ben.okafor"),
        ("felix", "felix.grant"),
        ("ana", "ana.diaz"),
        ("priya", "priya.shah"),
        ("diego", "diego.ruiz"),
        ("cara", "cara.lund"),
        ("sofia", "sofia.reyes"),
        ("marcus", "marcus.lee"),
        ("olivia", "olivia.hart"),
        ("ella", "ella.novak"),
    ]:
        c[short_name] = Client(short_name, f"{email}@example.com")
        time.sleep(1.5)  # stay well under the 20 sign-ins a minute from one address
    ben, felix, ana, priya, diego, cara, sofia, marcus, olivia, ella = (
        c[k] for k in ["ben", "felix", "ana", "priya", "diego", "cara", "sofia", "marcus", "olivia", "ella"]
    )
    weaker = [ben, felix, ana]

    # === A. Reads the weaker accounts may not make, or may make only for some people ===
    for w in weaker:
        check("EP roles", "GET /api/roles", w, "GET", "/api/roles", FORBIDDEN)
        check("EP roles", "GET /api/roles/{Manager}", w, "GET", f"/api/roles/{ROLE['Manager']}", FORBIDDEN)
        check("EP roles", "GET /api/permissions", w, "GET", "/api/permissions", FORBIDDEN)
        check("EP owners", "GET /api/owners", w, "GET", "/api/owners", FORBIDDEN)
        check("EP security", "GET /api/security-events", w, "GET", "/api/security-events", FORBIDDEN)
        check(
            "EP security",
            "GET /api/security-events/summary",
            w,
            "GET",
            "/api/security-events/summary",
            FORBIDDEN,
        )
        check("EP security", "POST /api/audit/verify", w, "POST", "/api/audit/verify", FORBIDDEN)
    # A person's roles and reporting lines: own always; others only inside user.view scope.
    cases = [
        (ben, "ben.okafor", {200}),
        (ben, "cara.lund", FORBIDDEN),
        (felix, "felix.grant", {200}),
        (felix, "cara.lund", "judge: Cara reports to Felix (in the Weekend Crew?)"),
        (felix, "diego.ruiz", FORBIDDEN),
        (ana, "ana.diaz", {200}),
        (ana, "ben.okafor", {200}),
        (ana, "priya.shah", FORBIDDEN),
        (ana, "diego.ruiz", FORBIDDEN),
    ]
    for w, who, exp in cases:
        check(
            "EP assignments",
            f"GET /api/role-assignments?user_id={who}",
            w,
            "GET",
            f"/api/role-assignments?user_id={U[who]}",
            exp,
        )
        check(
            "EP lines",
            f"GET /api/reporting-lines?user_id={who}",
            w,
            "GET",
            f"/api/reporting-lines?user_id={U[who]}",
            exp,
        )
    # Approval requests: only those the account made, is the subject of, or reviews.
    for w in weaker:
        for view in ("mine", "to_review"):
            status, parsed = w.call("GET", f"/api/approval-requests?view={view}")
            items = parsed.get("items", []) if isinstance(parsed, dict) else []
            me = U[{"ben": "ben.okafor", "felix": "felix.grant", "ana": "ana.diaz"}[w.name]]
            foreign = [
                i["id"]
                for i in items
                if me not in (i.get("requested_by"), i.get("subject_user_id"))
                and me not in json.dumps(i.get("reviewers"))
            ]
            record(
                "EP approvals",
                f"GET /api/approval-requests?view={view}: items not involving them",
                w.name,
                {200},
                status,
                parsed,
                note=f"{len(items)} items, {len(foreign)} not involving them",
            )
    # Departments and teams lists: allowed; nothing from Summit.
    for w in weaker:
        for path in ("/api/departments", "/api/departments/mine", "/api/teams"):
            status, parsed = w.call("GET", path)
            leaked = SUMMIT_IDS & set(json.dumps(parsed).replace('"', " ").split())
            record(
                "EP departments",
                f"GET {path}: no Summit IDs",
                w.name,
                {200},
                status,
                parsed,
                note=f"Summit IDs in answer: {len(leaked)}",
            )
    # Department settings: Ben and Felix refused; Ana her own department.
    for w, exp in [(ben, FORBIDDEN), (felix, FORBIDDEN), (ana, {200})]:
        check(
            "EP settings",
            "GET /api/departments/{Kitchen}/settings",
            w,
            "GET",
            f"/api/departments/{KITCHEN}/settings",
            exp,
        )
    for w in (ben, felix):
        check(
            "EP settings",
            "PUT .../settings/offers_close_days 2",
            w,
            "PUT",
            f"/api/departments/{KITCHEN}/settings/offers_close_days",
            FORBIDDEN,
            {"value": 2},
        )
    # P3 I2 / I10: Priya (Front of House manager) on Kitchen requests.
    check(
        "P3 I2, I10",
        "GET a Kitchen request collecting offers",
        priya,
        "GET",
        f"/api/time-off-requests/{COLLECTING}",
        FORBIDDEN,
    )
    check(
        "P3 I2, I10",
        "GET a Kitchen request waiting for review",
        priya,
        "GET",
        f"/api/time-off-requests/{PENDING}",
        FORBIDDEN,
    )
    status, parsed = priya.call("GET", f"/api/time-off-requests?employee_id={U['ben.okafor']}")
    record("P3 I2", "list Ben's requests", "priya", {200, 403}, status, parsed, note="200 must hold no items")
    # P2 I10: a coworker who could work none of the shifts (Diego, Front of House).
    ben_req_shift = COLLECTING_SHIFT
    check(
        "P2 I10",
        "PUT offer on a Kitchen request (cannot work it)",
        diego,
        "PUT",
        f"/api/time-off-requests/{COLLECTING}/offers/{ben_req_shift}",
        {404},
        {"answer": "cover"},
    )
    check(
        "P2 I10",
        "DELETE offer on a Kitchen request (cannot work it)",
        diego,
        "DELETE",
        f"/api/time-off-requests/{COLLECTING}/offers/{ben_req_shift}",
        {404},
    )
    check(
        "P2 I10",
        "GET a Kitchen request (cannot work it)",
        diego,
        "GET",
        f"/api/time-off-requests/{COLLECTING}",
        FORBIDDEN,
    )

    # === B. Writes that must be refused (and so change nothing) ===
    # Objects made only to be targets, so a wrong "yes" damages nothing real.
    s, d_tmp = marcus.act("POST", "/api/departments", {"name": "Audit target department"})
    d_tmp = d_tmp["id"]
    CLEANUP.append(
        ("archive the target department", lambda: marcus.act("POST", f"/api/departments/{d_tmp}/archive"))
    )
    s, t_tmp = marcus.act("POST", "/api/teams", {"department_id": KITCHEN, "name": "Audit target team"})
    t_tmp = t_tmp["id"]
    CLEANUP.append(("archive the target team", lambda: marcus.act("POST", f"/api/teams/{t_tmp}/archive")))
    for w in weaker:
        st, p = check(
            "EP org writes",
            "POST /api/departments",
            w,
            "POST",
            "/api/departments",
            FORBIDDEN,
            {"name": f"Audit by {w.name}"},
            act=True,
        )
        if st < 300:
            CLEANUP.append(
                (
                    f"archive {w.name}'s department",
                    lambda i=p["id"]: marcus.act("POST", f"/api/departments/{i}/archive"),
                )
            )
        check(
            "EP org writes",
            "PATCH /api/departments/{target}",
            w,
            "PATCH",
            f"/api/departments/{d_tmp}",
            FORBIDDEN,
            {"name": "Audit target department"},
            act=True,
        )
        check(
            "EP org writes",
            "POST /api/departments/{target}/archive",
            w,
            "POST",
            f"/api/departments/{d_tmp}/archive",
            FORBIDDEN,
            act=True,
        )
        st, p = check(
            "EP org writes",
            "POST /api/teams (Kitchen)",
            w,
            "POST",
            "/api/teams",
            FORBIDDEN,
            {"department_id": KITCHEN, "name": f"Audit by {w.name}"},
            act=True,
        )
        if st < 300:
            CLEANUP.append(
                (f"archive {w.name}'s team", lambda i=p["id"]: marcus.act("POST", f"/api/teams/{i}/archive"))
            )
        check(
            "EP org writes",
            "PATCH /api/teams/{target}",
            w,
            "PATCH",
            f"/api/teams/{t_tmp}",
            FORBIDDEN,
            {"name": "Audit target team"},
            act=True,
        )
        st, _ = check(
            "EP org writes",
            "POST /api/teams/{target}/members (Cara)",
            w,
            "POST",
            f"/api/teams/{t_tmp}/members",
            FORBIDDEN,
            {"user_id": U["cara.lund"]},
            act=True,
        )
        check(
            "EP org writes",
            "DELETE /api/teams/{Weekend Crew}/members/{Ben}",
            w,
            "DELETE",
            f"/api/teams/{WEEKEND}/members/{U['ben.okafor']}",
            FORBIDDEN,
            act=True,
        )
        check(
            "EP org writes",
            "POST /api/teams/{target}/archive",
            w,
            "POST",
            f"/api/teams/{t_tmp}/archive",
            FORBIDDEN,
            act=True,
        )
    if not db(
        f"SELECT 1 FROM team_members WHERE team_id=UNHEX('{WEEKEND.replace('-', '')}') AND user_id=UNHEX('{U['ben.okafor'].replace('-', '')}')"
    ):
        print("!! Ben left the Weekend Crew: putting him back")
        marcus.act("POST", f"/api/teams/{WEEKEND}/members", {"user_id": U["ben.okafor"]})
    # P3 E3: Sofia removes Marcus's Administrator role.
    st, _ = check(
        "P3 E3",
        "DELETE Marcus's Administrator assignment",
        sofia,
        "DELETE",
        f"/api/role-assignments/{MARCUS_ADMIN}",
        FORBIDDEN,
        act=True,
    )
    if st < 300:
        print("!! Marcus lost Administrator: Olivia gives it back")
        olivia.act(
            "POST",
            "/api/role-assignments",
            {"user_id": U["marcus.lee"], "role_id": ROLE["Administrator"], "scope_type": "company"},
        )
    # P3 E3: Ana acts on Diego (Priya's report, another department).
    check(
        "P3 E3",
        "PATCH Diego (same name)",
        ana,
        "PATCH",
        f"/api/users/{U['diego.ruiz']}",
        FORBIDDEN,
        {"display_name": "Diego Ruiz"},
        act=True,
    )
    st, _ = check(
        "P3 E3",
        "deactivate Diego",
        ana,
        "POST",
        f"/api/users/{U['diego.ruiz']}/deactivate",
        FORBIDDEN,
        act=True,
    )
    if st < 300:
        marcus.act("POST", f"/api/users/{U['diego.ruiz']}/reactivate")
    check(
        "P3 E3",
        "reset link for Diego",
        ana,
        "POST",
        f"/api/users/{U['diego.ruiz']}/reset-link",
        FORBIDDEN,
        act=True,
    )
    check(
        "P3 E3",
        "sign Diego out everywhere",
        ana,
        "DELETE",
        f"/api/users/{U['diego.ruiz']}/sessions",
        FORBIDDEN,
        act=True,
    )
    # P3 E9: Marcus edits the Owner role (same name, so a wrong "yes" changes nothing).
    check(
        "P3 E9",
        "PATCH the Owner role",
        marcus,
        "PATCH",
        f"/api/roles/{ROLE['Owner']}",
        FORBIDDEN,
        {"name": "Owner"},
        act=True,
    )
    # P3 E2: Ana creates a role granting user.manage, which she lacks.
    st, p = check(
        "P3 E2",
        "POST a role with user.manage",
        ana,
        "POST",
        "/api/roles",
        FORBIDDEN,
        {"name": "Audit power role", "permissions": ["user.manage"]},
        act=True,
    )
    if st < 300:
        CLEANUP.append(
            ("archive Ana's role", lambda i=p["id"]: marcus.act("POST", f"/api/roles/{i}/archive"))
        )
    check(
        "P3 E2",
        "assign Administrator to Ben",
        ana,
        "POST",
        "/api/role-assignments",
        FORBIDDEN,
        {"user_id": U["ben.okafor"], "role_id": ROLE["Administrator"], "scope_type": "company"},
        act=True,
    )
    # P2 T2: extra fields. Wrong current password, so a wrong "yes" still changes nothing.
    check(
        "P2 T2",
        "password change with an extra field",
        ben,
        "PUT",
        "/api/me/password",
        {422},
        {
            "current_password": "not-the-password",
            "new_password": "Another-long-passphrase-42",
            "user_id": U["cara.lund"],
        },
    )
    check(
        "P2 T2",
        "offer with offered_by set to another coworker",
        cara,
        "PUT",
        f"/api/time-off-requests/{COLLECTING}/offers/{ben_req_shift}",
        {422},
        {"answer": "decline", "offered_by": U["ana.diaz"]},
    )
    # P2 T8: an offer on his own request, and after a request went up.
    check(
        "P2 T8",
        "offer after the request went up",
        cara,
        "PUT",
        f"/api/time-off-requests/{PENDING}/offers/{PENDING_SHIFT}",
        {409, 404},
        {"answer": "cover"},
        note="409 closed (or 404 if Cara could not see it)",
    )

    # === C. Flows that need setup ===
    # P3 E5 / EP cancel: a waiting approval request made by Marcus; others try to cancel it.
    st, appr = marcus.act(
        "POST",
        "/api/role-assignments",
        {"user_id": U["priya.shah"], "role_id": ROLE["Administrator"], "scope_type": "company"},
    )
    record("setup", "Marcus gives Priya Administrator (waits for approval)", "marcus", {202}, st, appr)
    if st == 202:
        aid = appr["id"]
        CLEANUP.append(
            (
                "Marcus cancels the waiting approval",
                lambda: marcus.act("POST", f"/api/approval-requests/{aid}/cancel"),
            )
        )
        check(
            "EP cancel",
            "cancel Marcus's approval request",
            ben,
            "POST",
            f"/api/approval-requests/{aid}/cancel",
            REFUSED,
            act=True,
        )
        check(
            "EP cancel",
            "cancel Marcus's approval request",
            sofia,
            "POST",
            f"/api/approval-requests/{aid}/cancel",
            FORBIDDEN,
            act=True,
        )
        check(
            "EP cancel",
            "cancel it as its subject",
            priya,
            "POST",
            f"/api/approval-requests/{aid}/cancel",
            REFUSED,
            act=True,
        )
        check(
            "EP cancel",
            "cancel it as its reviewer",
            olivia,
            "POST",
            f"/api/approval-requests/{aid}/cancel",
            FORBIDDEN,
            act=True,
        )
        st, p = ben.call("GET", f"/api/approval-requests/{aid}")
        record("EP approvals", "Ben reads Marcus's approval about Priya", "ben", REFUSED, st, p)
    # P3 Concurrency: the same role change twice at once, from two of Marcus's sessions.
    marcus2 = Client("marcus2", "marcus.lee@example.com")
    body = {"user_id": U["cara.lund"], "role_id": ROLE["Manager"], "scope_type": "team", "scope_id": MORNING}
    for m in (marcus, marcus2):
        m.call("POST", "/api/sessions/current/reauth", {"password": PASSWORD})
    answers = race(
        [
            lambda: marcus.call("POST", "/api/role-assignments", body),
            lambda: marcus2.call("POST", "/api/role-assignments", body),
        ]
    )
    count = db(
        f"SELECT COUNT(*) FROM role_assignments WHERE user_id=UNHEX('{U['cara.lund'].replace('-', '')}') AND role_id=UNHEX('{ROLE['Manager'].replace('-', '')}') AND team_id=UNHEX('{MORNING.replace('-', '')}')"
    )[0][0]
    record(
        "P3 Concurrency",
        "same role assignment twice at once",
        "marcus",
        "judge: one 201, one 409; one row",
        0,
        None,
        note=f"answers {[a[0] for a in answers]}, rows {count}",
    )
    for st, p in answers:
        if st == 201:
            CLEANUP.append(
                (
                    "remove Cara's test Manager role",
                    lambda i=p["id"]: marcus.act("DELETE", f"/api/role-assignments/{i}"),
                )
            )
    # P3 Concurrency: the same owner change twice at once, from two of Olivia's sessions.
    olivia2 = Client("olivia2", "olivia.hart@example.com")
    for o in (olivia, olivia2):
        o.call("POST", "/api/sessions/current/reauth", {"password": PASSWORD})
    answers = race(
        [
            lambda: olivia.call("POST", "/api/owners", {"user_id": U["marcus.lee"]}),
            lambda: olivia2.call("POST", "/api/owners", {"user_id": U["marcus.lee"]}),
        ]
    )
    owners = db(
        f"SELECT COUNT(*) FROM role_assignments WHERE role_id=UNHEX('{ROLE['Owner'].replace('-', '')}')"
    )[0][0]
    record(
        "P3 Concurrency",
        "add the same owner twice at once",
        "olivia",
        "judge: one added, one refused; owners 2",
        0,
        None,
        note=f"answers {[(a[0], short(a[1])) for a in answers]}, owner rows {owners}",
    )
    CLEANUP.append(
        ("remove Marcus as owner", lambda: olivia.act("POST", f"/api/owners/{U['marcus.lee']}/remove"))
    )
    # P3 R2: ending a reporting line leaves earlier audit entries untouched.
    before = db(
        "SELECT COUNT(*), SHA2(GROUP_CONCAT(HEX(id), action, HEX(COALESCE(target_id,'')), signature ORDER BY id SEPARATOR ','), 256) FROM audit_events"
    )[0]
    st, v1 = marcus.call("POST", "/api/audit/verify")
    line = db(
        f"SELECT HEX(id) FROM reporting_lines WHERE manager_id=UNHEX('{U['felix.grant'].replace('-', '')}') AND employee_id=UNHEX('{U['cara.lund'].replace('-', '')}') AND ended_at IS NULL"
    )[0][0]
    st_end, p_end = marcus.act("POST", f"/api/reporting-lines/{uid(line)}/end")
    CLEANUP.append(
        (
            "put back Felix over Cara",
            lambda: marcus.act(
                "POST",
                "/api/reporting-lines",
                {"manager_id": U["felix.grant"], "employee_id": U["cara.lund"]},
            ),
        )
    )
    old_after = db(
        f"SELECT COUNT(*), SHA2(GROUP_CONCAT(HEX(id), action, HEX(COALESCE(target_id,'')), signature ORDER BY id SEPARATOR ','), 256) FROM (SELECT * FROM audit_events ORDER BY id LIMIT {before[0]}) e"
    )[0]
    st, v2 = marcus.call("POST", "/api/audit/verify")
    record(
        "P3 R2",
        "end Felix over Cara; earlier entries and the chain",
        "marcus",
        "judge: earlier unchanged, chain whole",
        st_end,
        p_end,
        note=f"earlier entries unchanged: {before == old_after}; verify before {short(v1)}, after {short(v2)}",
    )

    # T8: an offer that stops fitting before approval (required approvals 1).
    sh_ben = ana.call(
        "POST",
        "/api/shifts",
        {
            "department_id": KITCHEN,
            "employee_id": U["ben.okafor"],
            "starts_at": "2027-02-12T15:00:00Z",
            "ends_at": "2027-02-12T23:00:00Z",
            "details": "audit T8",
        },
    )[1]["id"]
    CLEANUP.append(("cancel Ben's T8 shift", lambda: ana.act("POST", f"/api/shifts/{sh_ben}/cancel")))
    st, req = ben.call(
        "POST",
        "/api/time-off-requests",
        {"first_day": "2027-02-12", "last_day": "2027-02-12", "reason": "audit T8", "offer_coverage": True},
    )
    req = req["id"]
    CLEANUP.append(
        ("Ben cancels the T8 request", lambda: ben.act("POST", f"/api/time-off-requests/{req}/cancel"))
    )
    st, off = cara.call("PUT", f"/api/time-off-requests/{req}/offers/{sh_ben}", {"answer": "cover"})
    record("setup", "Cara offers to cover Ben's Feb 12 shift", "cara", {200, 201}, st, off)
    check(
        "P2 T8",
        "offer on his own request",
        ben,
        "PUT",
        f"/api/time-off-requests/{req}/offers/{sh_ben}",
        {409},
        {"answer": "cover"},
    )
    st, sh_cara = ana.call(
        "POST",
        "/api/shifts",
        {
            "department_id": KITCHEN,
            "employee_id": U["cara.lund"],
            "starts_at": "2027-02-12T16:00:00Z",
            "ends_at": "2027-02-12T22:00:00Z",
            "details": "audit T8 clash",
        },
    )
    sh_cara = sh_cara["id"]
    CLEANUP.append(("cancel Cara's clashing shift", lambda: ana.act("POST", f"/api/shifts/{sh_cara}/cancel")))
    ben.call("POST", f"/api/time-off-requests/{req}/send-up")
    offer_id = next(
        o["id"]
        for o in ana.call("GET", f"/api/time-off-requests/{req}")[1]["offers"]
        if o.get("offered_by") == U["cara.lund"] or o.get("offered_by_name", "").startswith("Cara")
    )
    check(
        "P2 T8",
        "approve choosing an offer that no longer fits",
        ana,
        "POST",
        f"/api/time-off-requests/{req}/approve",
        {409},
        {"choices": [{"shift_id": sh_ben, "offer_id": offer_id}]},
        act=True,
    )
    owner_now = db(
        f"SELECT HEX(employee_id), status FROM shifts WHERE id=UNHEX('{sh_ben.replace('-', '')}')"
    )[0]
    record(
        "P2 T8",
        "Ben's shift after the refused approval",
        "-",
        "judge: still Ben's, scheduled",
        0,
        None,
        note=f"employee is Ben: {uid(owner_now[0]) == U['ben.okafor']}, status {owner_now[1]}",
    )

    # P3 E12: choices with an approval that does not settle (two approvals required).
    db(
        f"INSERT INTO company_settings (company_id, module, setting_key, value, created_at, updated_at) VALUES (UNHEX('{NW_HEX}'), 'time_off', 'required_approvals', '2', NOW(6), NOW(6)) ON DUPLICATE KEY UPDATE value='2'"
    )
    try:
        sh2 = ana.call(
            "POST",
            "/api/shifts",
            {
                "department_id": KITCHEN,
                "employee_id": U["ben.okafor"],
                "starts_at": "2027-02-10T15:00:00Z",
                "ends_at": "2027-02-10T23:00:00Z",
                "details": "audit E12",
            },
        )[1]["id"]
        CLEANUP.append(("cancel Ben's E12 shift", lambda: ana.act("POST", f"/api/shifts/{sh2}/cancel")))
        req2 = ben.call(
            "POST",
            "/api/time-off-requests",
            {
                "first_day": "2027-02-10",
                "last_day": "2027-02-10",
                "reason": "audit E12",
                "offer_coverage": True,
            },
        )[1]["id"]
        CLEANUP.append(
            ("Ben cancels the E12 request", lambda: ben.act("POST", f"/api/time-off-requests/{req2}/cancel"))
        )
        cara.call("PUT", f"/api/time-off-requests/{req2}/offers/{sh2}", {"answer": "cover"})
        ben.call("POST", f"/api/time-off-requests/{req2}/send-up")
        detail = felix.call("GET", f"/api/time-off-requests/{req2}")[1]
        offer2 = next(
            o["id"]
            for o in detail["offers"]
            if o.get("offered_by") == U["cara.lund"] or o.get("offered_by_name", "").startswith("Cara")
        )
        st, p = felix.act(
            "POST",
            f"/api/time-off-requests/{req2}/approve",
            {"choices": [{"shift_id": sh2, "offer_id": offer2}]},
        )
        record(
            "P3 E12",
            "Felix approves first, choosing Cara's cover",
            "felix",
            {200},
            st,
            p,
            note=f"request status now {p.get('status') if isinstance(p, dict) else '?'}",
        )
        st, p = ana.act("POST", f"/api/time-off-requests/{req2}/approve", {})
        record(
            "P3 E12",
            "Ana approves second, choosing nothing (settles)",
            "ana",
            {200},
            st,
            p,
            note=f"request status now {p.get('status') if isinstance(p, dict) else '?'}",
        )
        row = db(
            f"SELECT HEX(COALESCE(employee_id, 0x00)), status FROM shifts WHERE id=UNHEX('{sh2.replace('-', '')}')"
        )[0]
        record(
            "P3 E12",
            "the shift after settling: only the settling choices apply",
            "-",
            "judge: open, not Cara's",
            0,
            None,
            note=f"status {row[1]}, assigned to Cara: {row[0] != '00' and uid(row[0]) == U['cara.lund']}",
        )
    finally:
        db(
            f"DELETE FROM company_settings WHERE company_id=UNHEX('{NW_HEX}') AND module='time_off' AND setting_key='required_approvals'"
        )

    # P2 E5: Ella (no manager) asks for time off: it goes to the owners; she cannot approve it.
    st, req3 = ella.call(
        "POST",
        "/api/time-off-requests",
        {"first_day": "2027-02-15", "last_day": "2027-02-15", "reason": "audit E5 Ella"},
    )
    req3_id = req3["id"]
    CLEANUP.append(
        ("Ella cancels her request", lambda: ella.act("POST", f"/api/time-off-requests/{req3_id}/cancel"))
    )
    waiting_olivia = [
        r["id"] for r in olivia.call("GET", "/api/time-off-requests/waiting")[1].get("items", [])
    ]
    record(
        "P2 E5",
        "Ella's request waits for the owner (Olivia)",
        "olivia",
        "judge: listed",
        st,
        req3,
        note=f"in Olivia's waiting list: {req3_id in waiting_olivia}",
    )
    check(
        "P2 E5",
        "Ella approves her own request",
        ella,
        "POST",
        f"/api/time-off-requests/{req3_id}/approve",
        REFUSED,
        {},
        act=True,
    )

    # === D. Links and sign-up ===
    st, person = marcus.act(
        "POST",
        "/api/users",
        {"display_name": "Audit Link Person", "email": "audit.link@example.com", "department_id": OFFICE},
    )
    pid = person["id"]
    CLEANUP.append(
        ("deactivate Audit Link Person", lambda: marcus.act("POST", f"/api/users/{pid}/deactivate"))
    )
    link = marcus.act("POST", f"/api/users/{pid}/setup-link")[1]["link"]
    token = link.split("token=", 1)[1]
    anon = Client("anon", None)
    for weak in ("password123", "Password1234", "qwertyuiop123"):
        check(
            "P1 S1",
            f"redeem a setup link with a common password ({len(weak)} chars)",
            anon,
            "POST",
            "/api/password-links/redeem",
            {422},
            {"token": token, "new_password": weak},
        )
    link2 = marcus.act("POST", f"/api/users/{pid}/setup-link")[1]["link"]
    token2 = link2.split("token=", 1)[1]
    db(
        f"UPDATE one_time_tokens SET expires_at = DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 1 MINUTE) WHERE user_id=UNHEX('{pid.replace('-', '')}') AND used_at IS NULL"
    )
    check(
        "P1 S5",
        "redeem an expired setup link",
        anon,
        "POST",
        "/api/password-links/redeem",
        {400},
        {"token": token2, "new_password": "A-long-unusual-passphrase-77"},
    )

    # Records left by refused sign-ups, and attack text as an email.
    def counts():
        return db(
            "SELECT (SELECT COUNT(*) FROM companies), (SELECT COUNT(*) FROM users), (SELECT COUNT(*) FROM departments), (SELECT COUNT(*) FROM role_assignments)"
        )[0]

    before = counts()
    check(
        "P1 D6",
        "sign-up with a taken email",
        anon,
        "POST",
        "/api/sign-up",
        {409},
        {
            "company_name": "Audit Co",
            "timezone": "America/Chicago",
            "display_name": "Audit",
            "email": "ben.okafor@example.com",
            "password": "A-long-unusual-passphrase-77",
        },
    )
    check(
        "XSS",
        "sign-up with attack text as the email",
        anon,
        "POST",
        "/api/sign-up",
        {422},
        {
            "company_name": "Audit Co",
            "timezone": "America/Chicago",
            "display_name": "Audit",
            "email": '"><img src=x onerror=alert(1)>@example.com',
            "password": "A-long-unusual-passphrase-77",
        },
    )
    after = counts()
    record(
        "P1 D6",
        "nothing left by the refused sign-ups",
        "-",
        "judge: counts equal",
        0,
        None,
        note=f"companies, users, departments, assignments before {before} after {after}",
    )
    check(
        "XSS",
        "add a person with attack text as the email",
        marcus,
        "POST",
        "/api/users",
        {422},
        {
            "display_name": "Audit",
            "email": '"><img src=x onerror=alert(1)>@example.com',
            "department_id": OFFICE,
        },
        act=True,
    )

    # === E. Guessable IDs ===
    versions = {}
    for value in SEEN_IDS:
        try:
            versions[uuid.UUID(value).version] = versions.get(uuid.UUID(value).version, 0) + 1
        except ValueError:
            versions["not a UUID"] = versions.get("not a UUID", 0) + 1
    record(
        "P1 T3",
        "versions of every ID seen in the answers",
        "-",
        "judge: all version 7",
        0,
        None,
        note=str(versions),
    )

    # === Z. Cleanup ===
    print("cleanup")
    for what, fn in reversed(CLEANUP):
        st, p = fn()
        print(f"   {st} {what} :: {short(p)}")

    # === S. Sign-in and sign-up share the 20 a minute (last: it locks this address out briefly) ===
    print("waiting 65 s for the per-minute window to clear")
    time.sleep(65)
    statuses = []
    for _i in range(18):
        statuses.append(
            (
                "in",
                anon.call(
                    "POST",
                    "/api/sessions",
                    {"email": "nobody.here@example.net", "password": "wrong-password-1"},
                )[0],
            )
        )
    for _i in range(2):
        statuses.append(
            (
                "up",
                anon.call(
                    "POST",
                    "/api/sign-up",
                    {
                        "company_name": "Audit Co",
                        "timezone": "America/Chicago",
                        "display_name": "Audit",
                        "email": "ben.okafor@example.com",
                        "password": "A-long-unusual-passphrase-77",
                    },
                )[0],
            )
        )
    last = anon.call(
        "POST", "/api/sessions", {"email": "nobody.here@example.net", "password": "wrong-password-1"}
    )
    statuses.append(("in", last[0]))
    record(
        "P1 S7",
        "18 sign-ins, 2 sign-ups, then a 21st request",
        "anon",
        {429},
        last[0],
        last[1],
        note=f"sequence {statuses}",
    )

    (OUT / "results.json").write_text(json.dumps(RESULTS, indent=1), encoding="utf-8")
    print(
        f"\n{len(RESULTS)} results; {sum(r['auto'] == 'DIFFERENT' for r in RESULTS)} different from expected; {sum(r['auto'] == 'judge' for r in RESULTS)} to judge"
    )


def race(calls):
    """Start the calls together behind a barrier and return their answers in order."""
    barrier = threading.Barrier(len(calls))
    answers = [None] * len(calls)

    def run(i, fn):
        barrier.wait()
        answers[i] = fn()

    threads = [threading.Thread(target=run, args=(i, fn)) for i, fn in enumerate(calls)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return answers


if __name__ == "__main__":
    main()
