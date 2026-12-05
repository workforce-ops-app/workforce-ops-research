"""Finish xss_setup.py from where it stopped (the person had no role)."""

import importlib.util
import json
import sys

sys.argv = ["x", "C:/Users/mtros/Programming/Workforce_Ops_App/workforce-ops-backend/.env", "gap-run"]
spec = importlib.util.spec_from_file_location("g", "gap_tests.py")
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)
marcus = g.Client("marcus", "marcus.lee@example.com")
pid, p2id = g.user_id("audit.xss.person@example.com"), g.user_id("audit.dept@example.com")
did = g.uid(g.db("SELECT HEX(id) FROM departments WHERE name LIKE '%Audit dept'")[0][0])
shift = g.uid(
    g.db(
        f"SELECT HEX(id) FROM shifts WHERE employee_id=UNHEX('{pid.replace('-', '')}') AND status='scheduled'"
    )[0][0]
)
print(
    "employee role",
    marcus.act(
        "POST",
        "/api/role-assignments",
        {"user_id": pid, "role_id": g.ROLE["Employee"], "scope_type": "department", "scope_id": g.KITCHEN},
    )[0],
)
xp = g.Client("xss", "audit.xss.person@example.com")
st, t = xp.call(
    "POST",
    "/api/time-off-requests",
    {"first_day": "2027-02-18", "last_day": "2027-02-18", "reason": "audit xss"},
)
print("time off", st, g.short(t))
st, a = marcus.act(
    "POST",
    "/api/role-assignments",
    {"user_id": pid, "role_id": g.ROLE["Administrator"], "scope_type": "company"},
)
print("approval", st, g.short(a))
ids = {
    "name": "<img src=x onerror=alert(1)>",
    "dept_name": '"><svg onload=alert(1)> Audit dept',
    "role_text": '"><img src=x onerror=alert(2)> prep',
    "dept": did,
    "dept_person": p2id,
    "person": pid,
    "shift": shift,
    "time_off": t.get("id"),
    "approval": a.get("id"),
    "kitchen": g.KITCHEN,
    "week": "2027-02-08",
}
json.dump(ids, open("gap-run/xss-ids.json", "w"), indent=1)
print(json.dumps(ids, indent=1))
