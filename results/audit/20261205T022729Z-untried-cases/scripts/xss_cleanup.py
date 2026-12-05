"""Undo xss_setup*.py: cancel, deactivate, archive."""

import importlib.util
import json
import sys

sys.argv = ["x", "C:/Users/mtros/Programming/Workforce_Ops_App/workforce-ops-backend/.env", "gap-run"]
spec = importlib.util.spec_from_file_location("g", "gap_tests.py")
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)
ids = json.load(open("gap-run/xss-ids.json"))
marcus, ana, xp = (
    g.Client("marcus", "marcus.lee@example.com"),
    g.Client("ana", "ana.diaz@example.com"),
    g.Client("xss", "audit.xss.person@example.com"),
)
for what, (c, m, p) in {
    "cancel the Administrator approval": (marcus, "POST", f"/api/approval-requests/{ids['approval']}/cancel"),
    "cancel the time-off request": (xp, "POST", f"/api/time-off-requests/{ids['time_off']}/cancel"),
    "cancel the shift": (ana, "POST", f"/api/shifts/{ids['shift']}/cancel"),
    "deactivate the attack-name person": (marcus, "POST", f"/api/users/{ids['person']}/deactivate"),
    "deactivate Audit Dept Person": (marcus, "POST", f"/api/users/{ids['dept_person']}/deactivate"),
    "archive the attack-name department": (marcus, "POST", f"/api/departments/{ids['dept']}/archive"),
}.items():
    st, body = c.act(m, p)
    print(st, what, "::", g.short(body))
