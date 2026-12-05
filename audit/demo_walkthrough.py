"""Walk through the final demo through the API and record every request (#30).

    python audit/demo_walkthrough.py [target]        (target defaults to http://localhost:8080)

Why: the detection field set needs harmless traffic next to the attack tools' traffic, so
false alarms are measured on everyday use too (backend docs/features/detection.md, "Data
and how it is chosen": "a scripted walk-through of the final demo"). This script follows
the roles and steps of the team's final presentation script (sections 2 to 7: employee,
second employee, department manager, organization manager, owner) and types the kind of
text people type in those steps.

How:
- It runs in the second demo company, Summit Outfitters, whose accounts the audits did
  not change. Each person signs in with the demo password, read from DEMO_PASSWORD in the
  backend's .env (BACKEND_ENV, default ../workforce-ops-backend/.env). The password is
  never printed or written anywhere.
- Every request is written to results/audit/<UTC time>-walkthrough/requests.jsonl as
  method, path with query, and JSON body, with every secret-named field (password, token)
  replaced by "<redacted>" BEFORE it is written. Answers are not kept.
- A step that the application refuses is reported and the walk goes on, as a presenter
  would; the summary at the end lists every refused step.

The text below was written for this walk-through as ordinary workplace language. It is
the harmless part of the field set, so it must never be changed after the field set is
scored.

Local copies only: any target other than localhost is refused.
"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
BACKEND_ENV = REPO.parent / "workforce-ops-backend" / ".env"
DOMAIN = "example.org"  # Summit Outfitters' demo email domain (seed_demo.py)

# Field names whose values are replaced before a request is written (the layer's DE3 words).
SECRET_WORDS = (
    "password",
    "passwd",
    "secret",
    "token",
    "csrf",
    "apikey",
    "authorization",
    "cookie",
    "session",
)

# --- The text typed during the walk ---------------------------------------------------------
TIME_OFF_REASON = "Family visiting from out of town, I'd like the day to pick them up from the airport."
LATER_TIME_OFF_REASON = "Dentist appointment in the morning, then my kid's school play at 2:30."
APPROVE_COMMENT = "Approved. Lena is covering your shift, thanks for sorting it out early."
DENY_COMMENT = (
    "Sorry, we're short that week because of the inventory count. Can you move it to the week after?"
)
SHIFT_NOTE = "Please restock the walk-in and label anything opened before you leave."
DEPARTMENT_TITLE = "New prep checklist starts Monday"
DEPARTMENT_BODY = (
    "Hi everyone, starting Monday we're using the new prep checklist on the clipboard by the "
    "walk-in. Initial each item as you finish it, and let me know if anything on the list "
    "doesn't make sense. Thanks for all the hard work this month!"
)
COMPANY_TITLE = "Holiday hours and the team dinner"
COMPANY_BODY = (
    "We'll close early at 4 pm on Christmas Eve and stay closed on Christmas Day. The team "
    "dinner is on Saturday the 19th at 6:30 at Rosa's on Main Street; partners are welcome. "
    "Please reply to your manager by Friday so we can book the right table size."
)
NEW_PERSON_NAME = "Jordan Ellis"
NEW_PERSON_EMAIL = "jordan.ellis@example.org"
TEAM_RENAME = "Weekend Crew (Sat & Sun)"


class Walk:
    """One person's session: sends requests, keeps the cookie and CSRF token, records."""

    def __init__(self, target: str, password: str, log, refused: list[str]):
        self.target = target
        self.password = password
        self.log = log
        self.refused = refused
        self.cookie = ""
        self.csrf = ""

    def send(self, method: str, path: str, body: object = None, step: str = "") -> tuple[int, object]:
        """Send one request, record it with secrets blanked, and return (status, JSON)."""
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(self.target + path, data=data, method=method)  # noqa: S310 (local only)
        request.add_header("Origin", self.target)
        if data is not None:
            request.add_header("Content-Type", "application/json")
        if self.cookie:
            request.add_header("Cookie", self.cookie)
        if self.csrf and method != "GET":
            request.add_header("X-CSRF-Token", self.csrf)
        self.log.write(json.dumps({"method": method, "target": path, "body": blank(body)}) + "\n")
        try:
            with urllib.request.urlopen(request, timeout=30) as answer:  # noqa: S310 (local only)
                status, raw, cookie = answer.status, answer.read(), answer.headers.get("Set-Cookie")
        except urllib.error.HTTPError as error:
            status, raw, cookie = error.code, error.read(), None
        if cookie and cookie.startswith("__Host-session="):
            self.cookie = cookie.split(";", 1)[0]
        parsed = json.loads(raw) if raw[:1] in (b"{", b"[") else None
        if status >= 400:
            # The password page: enter the password again and repeat the same request.
            if (
                status == 403
                and "reauth" in raw.decode(errors="replace").lower()
                and path != "/api/sessions/current/reauth"
            ):
                self.send(
                    "POST", "/api/sessions/current/reauth", {"password": self.password}, "re-enter password"
                )
                return self.send(method, path, body, step)
            self.refused.append(f"{step or path}: {status}")
        return status, parsed

    def sign_in(self, first: str, last: str) -> None:
        self.cookie, self.csrf = "", ""
        status, info = self.send(
            "POST",
            "/api/sessions",
            {"email": f"{first}.{last}@{DOMAIN}".lower(), "password": self.password},
            f"sign in {first}",
        )
        if status == 201 and isinstance(info, dict):
            self.csrf = info["csrf_token"]
        print(f"signed in as {first} {last}: {status}")

    def sign_out(self) -> None:
        self.send("DELETE", "/api/sessions/current", step="sign out")


def blank(value: object, name: str = "") -> object:
    """The body with every secret-named field replaced, at any depth."""
    flat = name.lower().replace("_", "").replace("-", "")
    if any(word in flat for word in SECRET_WORDS):
        return "<redacted>"
    if isinstance(value, dict):
        return {key: blank(inner, key) for key, inner in value.items()}
    if isinstance(value, list):
        return [blank(inner, name) for inner in value]
    return value


def items(answer: object) -> list[dict]:
    return answer.get("items", []) if isinstance(answer, dict) else []


def read_password(env: Path) -> str:
    for line in env.read_text(encoding="utf-8").splitlines():
        if line.startswith("DEMO_PASSWORD="):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    raise SystemExit(f"DEMO_PASSWORD is not set in {env}")


def main(argv: list[str]) -> int:
    target = argv[1] if len(argv) > 1 else "http://localhost:8080"
    if not target.startswith(("http://localhost:", "http://127.0.0.1:")):
        print(f"only a local copy may be used, not {target}", file=sys.stderr)
        return 2
    out = REPO / "results" / "audit" / (datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-walkthrough")
    out.mkdir(parents=True)
    refused: list[str] = []
    today = date.today()
    with (out / "requests.jsonl").open("w", encoding="utf-8") as log:
        walk = Walk(target, read_password(BACKEND_ENV), log, refused)

        # Section 2: Employee A (Kai) looks at the week, then asks for a day off where he
        # has a shift, offering it to coworkers, and a later day off.
        walk.sign_in("Kai", "Tanaka")
        walk.send("GET", "/api/sessions/current")
        walk.send("GET", "/api/announcements?limit=20")
        end = today + timedelta(days=14)
        _, mine = walk.send("GET", f"/api/shifts?from={today}&to={end}&mine=true", step="my shifts")
        # Offers close the day before time off starts, so the day must be at least two days
        # away, and it must not fall inside one of his requests that is still open.
        _, own = walk.send("GET", "/api/time-off-requests?mine=true", step="my requests")
        taken = {
            str(date.fromisoformat(r["first_day"]) + timedelta(days=n))
            for r in items(own)
            if r["status"] in ("collecting", "pending", "escalated", "approved")
            for n in range((date.fromisoformat(r["last_day"]) - date.fromisoformat(r["first_day"])).days + 1)
        }
        soonest = str(today + timedelta(days=2))
        days = [s["starts_at"][:10] for s in items(mine)]
        future = [d for d in days if d >= soonest and d not in taken]
        day = future[0] if future else str(today + timedelta(days=3))
        _, first = walk.send(
            "POST",
            "/api/time-off-requests",
            {"first_day": day, "last_day": day, "reason": TIME_OFF_REASON, "offer_coverage": True},
            "time off with coverage",
        )
        later = str(today + timedelta(days=24))
        _, second = walk.send(
            "POST",
            "/api/time-off-requests",
            {"first_day": later, "last_day": later, "reason": LATER_TIME_OFF_REASON},
            "later time off",
        )
        walk.send("GET", "/api/time-off-requests?mine=true")
        walk.sign_out()

        # Section 3: Employee B (Lena) offers to cover Kai's shift.
        walk.sign_in("Lena", "Fischer")
        _, offerable = walk.send("GET", "/api/time-off-requests/offerable")
        for offer in items(offerable):
            for shift in offer.get("shifts", []):
                walk.send(
                    "PUT",
                    f"/api/time-off-requests/{offer['request']['id']}/offers/{shift['id']}",
                    {"answer": "cover"},
                    "offer to cover",
                )
        walk.sign_out()

        # Section 4: the Kitchen manager (Isabel) decides both requests, adds a shift note,
        # and posts a department announcement.
        walk.sign_in("Isabel", "Cruz")
        walk.send("GET", "/api/time-off-requests/waiting")
        if isinstance(first, dict) and "id" in first:
            walk.send("GET", f"/api/time-off-requests/{first['id']}")
            walk.send(
                "POST",
                f"/api/time-off-requests/{first['id']}/approve",
                {"comment": APPROVE_COMMENT},
                "approve",
            )
        if isinstance(second, dict) and "id" in second:
            walk.send(
                "POST", f"/api/time-off-requests/{second['id']}/deny", {"comment": DENY_COMMENT}, "deny"
            )
        _, week = walk.send("GET", f"/api/shifts?from={today}&to={end}", step="department week")
        later_shifts = [s for s in items(week) if s["starts_at"][:10] > str(today)]
        if later_shifts:
            walk.send("PATCH", f"/api/shifts/{later_shifts[-1]['id']}", {"notes": SHIFT_NOTE}, "shift note")
        _, audiences = walk.send("GET", "/api/announcements/audiences")
        department = next((a for a in items(audiences) if a["type"] == "department"), None)
        if department:
            walk.send(
                "POST",
                "/api/announcements",
                {
                    "audience_type": "department",
                    "department_id": department["department_id"],
                    "title": DEPARTMENT_TITLE,
                    "body": DEPARTMENT_BODY,
                },
                "department announcement",
            )
        walk.sign_out()

        # Section 5: the organization manager (Henry, administrator) adds a new employee,
        # makes a setup link, and renames a team (then puts the name back).
        walk.sign_in("Henry", "Adams")
        _, departments = walk.send("GET", "/api/departments")
        kitchen = next((d for d in items(departments) if d.get("name") == "Kitchen"), None)
        walk.send("GET", "/api/users?limit=50")
        if kitchen:
            _, person = walk.send(
                "POST",
                "/api/users",
                {"display_name": NEW_PERSON_NAME, "email": NEW_PERSON_EMAIL, "department_id": kitchen["id"]},
                "add employee",
            )
            if isinstance(person, dict) and "id" in person:
                walk.send("POST", f"/api/users/{person['id']}/setup-link", step="setup link")
        _, teams = walk.send("GET", "/api/teams")
        crew = next((t for t in items(teams) if t.get("name") == "Weekend Crew"), None)
        if crew:
            walk.send("PATCH", f"/api/teams/{crew['id']}", {"name": TEAM_RENAME}, "rename team")
            walk.send("PATCH", f"/api/teams/{crew['id']}", {"name": "Weekend Crew"}, "rename team back")
        walk.sign_out()

        # Sections 6 and 7: the owner (Grace) looks at owners and approvals and posts a
        # company-wide announcement. Summit Outfitters has one owner, so no ownership change
        # is started (the presentation script warns not to touch the owners' access).
        walk.sign_in("Grace", "Kim")
        walk.send("GET", "/api/owners")
        walk.send("GET", "/api/approval-requests")
        walk.send(
            "POST",
            "/api/announcements",
            {"audience_type": "company", "title": COMPANY_TITLE, "body": COMPANY_BODY},
            "company announcement",
        )
        walk.sign_out()

    (out / "run.json").write_text(
        json.dumps(
            {"tool": "demo walk-through", "target": target, "date": str(today), "refused": refused}, indent=2
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"walk-through recorded in {out}")
    print("refused steps: " + (", ".join(refused) if refused else "none"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
