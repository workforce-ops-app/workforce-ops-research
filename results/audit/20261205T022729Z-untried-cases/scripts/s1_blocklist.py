"""P1 S1: a common password of 15+ characters (from the app's own blocklist) on set-password."""

import importlib.util
import sys

sys.argv = ["x", "C:/Users/mtros/Programming/Workforce_Ops_App/workforce-ops-backend/.env", "gap-run"]
spec = importlib.util.spec_from_file_location("g", "gap_tests.py")
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)
words = [
    line
    for line in open(
        "C:/Users/mtros/Programming/Workforce_Ops_App/workforce-ops-backend/app/auth/common-passwords.txt",
        encoding="utf-8",
    )
    .read()
    .splitlines()
    if line and not line.startswith("#")
]
weak = words[0]
marcus = g.Client("marcus", "marcus.lee@example.com")
st, p = marcus.act(
    "POST",
    "/api/users",
    {
        "display_name": "Audit Link Person 2",
        "email": "audit.link2@example.com",
        "department_id": g.OFFICE,
        "manager_id": g.U["marcus.lee"],
    },
)
token = marcus.act("POST", f"/api/users/{p['id']}/setup-link")[1]["link"].split("token=", 1)[1]
st, body = g.Client("anon", None).call(
    "POST", "/api/password-links/redeem", {"token": token, "new_password": weak}
)
print(f"blocklist entry of {len(weak)} characters -> {st} :: {g.short(body)}")
print("cleanup:", marcus.act("POST", f"/api/users/{p['id']}/deactivate")[0])
