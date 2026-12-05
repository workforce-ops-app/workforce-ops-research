"""S7 retest: do sign-ups count toward the 20 sign-ins a minute per address?
Starts just after a minute boundary (the limit's windows are fixed clock minutes),
sends 19 failed sign-ins, 1 sign-up, then 1 more sign-in, recording time and answer."""

import json
import time
import urllib.error
import urllib.request

BASE = "http://localhost:8080"


def post(path, body):
    req = urllib.request.Request(
        BASE + path,
        json.dumps(body).encode(),
        method="POST",
        headers={"Origin": BASE, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.headers.get("Retry-After"), r.read().decode()[:90]
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Retry-After"), e.read().decode()[:90]


while time.time() % 60 > 1.0 or time.time() % 60 < 0.2:
    time.sleep(0.05)
start = time.time()
rows = []
for _i in range(19):
    rows.append(
        (
            "sign-in",
            *post("/api/sessions", {"email": "nobody.here@example.net", "password": "wrong-password-1"}),
        )
    )
rows.append(
    (
        "sign-up",
        *post(
            "/api/sign-up",
            {
                "company_name": "Audit Co",
                "timezone": "America/Chicago",
                "display_name": "Audit",
                "email": "ben.okafor@example.com",
                "password": "A-long-unusual-passphrase-77",
            },
        ),
    )
)
rows.append(
    ("sign-in", *post("/api/sessions", {"email": "nobody.here@example.net", "password": "wrong-password-1"}))
)
end = time.time()
print(
    f"started at second {start % 60:.1f} of the minute, took {end - start:.1f} s; same window: {int(start // 60) == int(end // 60)}"
)
for n, (kind, status, retry, body) in enumerate(rows, 1):
    print(
        n,
        kind,
        status,
        f"Retry-After={retry}" if retry else "",
        body if status == 429 or kind == "sign-up" else "",
    )
