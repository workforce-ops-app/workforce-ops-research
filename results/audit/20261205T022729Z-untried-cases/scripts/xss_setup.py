"""Setup for the screens' untried XSS cases: records whose text is attack input.
Writes their IDs to gap-run/xss-ids.json (no secrets). Undo with xss_cleanup.py."""

import importlib.util
import json
import sys

sys.argv = ["x", "C:/Users/mtros/Programming/Workforce_Ops_App/workforce-ops-backend/.env", "gap-run"]
spec = importlib.util.spec_from_file_location("g", "gap_tests.py")
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)
NAME = "<img src=x onerror=alert(1)>"
DEPT = '"><svg onload=alert(1)> Audit dept'
ROLE_TEXT = '"><img src=x onerror=alert(2)> prep'
marcus, ana, olivia = (
    g.Client("marcus", "marcus.lee@example.com"),
    g.Client("ana", "ana.diaz@example.com"),
    g.Client("olivia", "olivia.hart@example.com"),
)
ids = {"name": NAME, "dept_name": DEPT, "role_text": ROLE_TEXT}
found = [x for x in marcus.call("GET", "/api/departments")[1]["items"] if x["name"] == DEPT]
d = found[0] if found else marcus.act("POST", "/api/departments", {"name": DEPT})[1]
print("dept", d["id"])
ids["dept"] = d["id"]
st, p2 = marcus.act(
    "POST",
    "/api/users",
    {
        "display_name": "Audit Dept Person",
        "email": "audit.dept@example.com",
        "department_id": d["id"],
        "manager_id": g.U["marcus.lee"],
    },
)
print("person in dept", st)
ids["dept_person"] = p2["id"]
st, p = marcus.act(
    "POST",
    "/api/users",
    {
        "display_name": NAME,
        "email": "audit.xss.person@example.com",
        "department_id": g.KITCHEN,
        "manager_id": g.U["ana.diaz"],
    },
)
print("xss person", st, g.short(p))
ids["person"] = p["id"]
token = marcus.act("POST", f"/api/users/{p['id']}/setup-link")[1]["link"].split("token=", 1)[1]
anon = g.Client("anon", None)
print(
    "redeem", anon.call("POST", "/api/password-links/redeem", {"token": token, "new_password": g.PASSWORD})[0]
)
st, sh = ana.call(
    "POST",
    "/api/shifts",
    {
        "department_id": g.KITCHEN,
        "employee_id": p["id"],
        "starts_at": "2027-02-09T15:00:00Z",
        "ends_at": "2027-02-09T23:00:00Z",
        "details": ROLE_TEXT,
    },
)
print("shift", st, g.short(sh))
ids["shift"] = sh["id"]
xp = g.Client("xss", "audit.xss.person@example.com")
st, t = xp.call(
    "POST",
    "/api/time-off-requests",
    {"first_day": "2027-02-18", "last_day": "2027-02-18", "reason": "audit xss"},
)
print("time off", st, g.short(t))
ids["time_off"] = t["id"]
st, a = marcus.act(
    "POST",
    "/api/role-assignments",
    {"user_id": p["id"], "role_id": g.ROLE["Administrator"], "scope_type": "company"},
)
print("approval", st, g.short(a))
ids["approval"] = a.get("id")
ids.update({"kitchen": g.KITCHEN, "week": "2027-02-08"})
json.dump(ids, open("gap-run/xss-ids.json", "w"), indent=1)
