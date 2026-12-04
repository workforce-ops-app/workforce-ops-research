"""Build the detection field set from recorded audit traffic (#30, RQ1).

    python -m scripts.build_field_dataset            # write datasets/field/
    python -m scripts.build_field_dataset --check    # rebuild in a scratch folder and compare

Why: the held-out test set comes from the same public collections the patterns were tuned
on. The field set checks the numbers on traffic the patterns were NOT built from: the
requests the attack tools sent to the running application (backend
docs/features/detection.md, "Data and how it is chosen"), plus a walk-through of the demo
as harmless traffic.

The rules, written down before anything is scored:

1. Sources. Every request of the recorded ZAP API scan (audit/run_zap.sh with RECORD=1,
   messages.jsonl) and of the recorded sqlmap run (audit/run_sqlmap.sh, traffic-*.txt),
   both against the local copy at the final audits' commits. Harmless: every request of
   the demo walk-through, saved from Burp and redacted (audit/redact_burp.py), if present.
2. Where values come from: the same three places the detection layer reads (query string
   values, path segments after /api/, and the strings inside a JSON body), each with its
   field name. In the walk-through, fields with secret-like names are left out, as the
   layer does (DE3); in tool traffic they are kept, because the tool wrote those values
   itself and they hold its payloads, not anyone's password.
3. Labels come from the tool, never from the detector:
   - each ZAP request carries the ID of the scan rule that sent it (X-ZAP-Scan-ID);
     ZAP_LABELS maps the rules for the five evaluated types, and requests of any other
     rule are left out, with the reason in ZAP_EXCLUDED;
   - every sqlmap request is SQL injection, except its first heuristic check of a
     protection in front of the site, which deliberately mixes attack types in one value;
   - every walk-through value is harmless.
4. Only injected values count: a (field, value) pair that also appears in the tool's own
   baseline requests (ZAP requests without a scan rule; sqlmap's template values) is the
   original value, not an attack, and is left out.
5. The test set's rules 2 and 3: duplicates within a label removed after the detector's
   normalization, and at most 1,000 entries per attack type, sampled with the same seed.
6. Not built from: an entry whose normalized text equals an entry of tuning.jsonl is left
   out, so no score comes from a payload the patterns were tuned on.

Output: datasets/field/field.jsonl (entries with id, label, source, field, text),
summary.json (the counts at every step), and SHA256SUMS. The entries are attack strings:
DATA. They are read and written as text; nothing here runs or sends them.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from scripts.build_detection_datasets import Entry, remove_duplicates, sample
from scripts.vendor.backend_normalize import normalize

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "datasets" / "field"
TUNING = REPO / "datasets" / "detection" / "tuning.jsonl"

# The recorded runs (committed under results/audit/).
ZAP_RUN = REPO / "results" / "audit" / "20261204T185844Z-zap-api"
SQLMAP_RUN = REPO / "results" / "audit" / "20261204T190147Z-sqlmap"
# The demo walk-through, saved from Burp and redacted; optional until it is recorded.
WALKTHROUGH = REPO / "results" / "audit" / "walkthrough" / "proxy-history.redacted.xml"

# The test set's seed and per-type limit (datasets/detection/sources.toml), reused so both
# sets follow the same rule 3.
SEED = 20261112
LIMIT = 1000
HARMLESS = "harmless"
# The files the build writes, in the order SHA256SUMS lists them.
OUTPUTS = ("field.jsonl", "summary.json")

# Rule 3: ZAP scan rules for the five evaluated types (IDs from zaproxy.org/docs/alerts/).
ZAP_LABELS = {
    "40018": "sql_injection",  # SQL Injection
    "90020": "command_injection",  # Remote OS Command Injection
    "30002": "format_string",  # Format String Error
    "90035": "format_string",  # Server Side Template Injection
    "90036": "format_string",  # Server Side Template Injection (Blind)
    "6": "path_traversal",  # Path Traversal
    "40012": "xss",  # Cross Site Scripting (Reflected)
    "40014": "xss",  # Cross Site Scripting (Persistent)
}
# Rules that test another kind of attack, left out (the test set's rule 1).
ZAP_EXCLUDED = {
    "0": "Directory Browsing: requests for folder listings, no injected value",
    "7": "Remote File Inclusion: outside URLs, another attack type",
    "20019": "External Redirect: outside URLs, another attack type",
    "30001": "Buffer Overflow: long runs of one character, another attack type",
    "40003": "CRLF Injection: header splitting, another attack type",
    "40008": "Parameter Tampering: missing or odd values, not an injection",
    "40009": "Server Side Include: another attack type",
    "40042": "Spring Actuator check: a probe for one framework, no injected value",
    "90017": "XSLT Injection: another attack type",
    "90019": "Server Side Code Injection: PHP and ASP code, another attack type",
    "90021": "XPath Injection: another attack type",
    "90034": "Cloud Metadata: a probe for one address, no injected value",
}

# The layer's rule for secret-like field names (backend docs/features/detection.md, DE3).
_SECRET = ("password", "passwd", "secret", "token", "csrf", "apikey", "authorization", "cookie", "session")
_SCAN_ID = re.compile(r"(?im)^X-ZAP-Scan-ID:\s*(\S+)")
# sqlmap's first check for a protection in front of the site: one value that mixes SQL,
# script, and path attacks on purpose, sent in a parameter with a random name.
_SQLMAP_PROTECTION_CHECK = re.compile(r"AND 1=1 UNION ALL SELECT 1,NULL,'<script>")


# --- Reading one request --------------------------------------------------------------------


def is_secret(name: str) -> bool:
    """DE3's test: the lowercased name without _ and - contains a secret-like word."""
    flat = name.lower().replace("_", "").replace("-", "")
    return any(word in flat for word in _SECRET)


def json_strings(value: object, prefix: str) -> list[tuple[str, str]]:
    """Every string inside a parsed JSON value, with its field name (body.a.b[0])."""
    found: list[tuple[str, str]] = []
    if isinstance(value, str):
        found.append((prefix, value))
    elif isinstance(value, dict):
        for key, inner in value.items():
            found.extend(json_strings(inner, f"{prefix}.{key}"))
    elif isinstance(value, list):
        for index, inner in enumerate(value):
            found.extend(json_strings(inner, f"{prefix}[{index}]"))
    return found


def request_values(target: str, body: str) -> list[tuple[str, str]]:
    """Rule 2: the (field, value) pairs of one request: query values, path segments after
    /api/, and the strings of a JSON body. A body that is not JSON gives no values, as in
    the layer, which reads only JSON bodies."""
    parts = urlsplit(target)
    values = [(f"query.{name}", value) for name, value in parse_qsl(parts.query, keep_blank_values=True)]
    segments = parts.path.split("/")
    if len(segments) > 2 and segments[1] == "api":
        values += [(f"path.{i}", unquote(segment)) for i, segment in enumerate(segments[2:]) if segment]
    if body.strip():
        try:
            values += json_strings(json.loads(body), "body")
        except ValueError:
            pass
    return values


def split_raw(raw: str) -> tuple[str, str, str]:
    """A raw HTTP request as (header block, request target, body)."""
    head, _, body = raw.replace("\r\n", "\n").partition("\n\n")
    first = head.split("\n", 1)[0].split(" ")
    return head, (first[1] if len(first) > 1 else ""), body


# --- The sources ----------------------------------------------------------------------------


def zap_entries(run: Path, counts: Counter[str]) -> list[Entry]:
    """Rules 1, 3 and 4 for the ZAP scan."""
    tagged: list[tuple[int, str, str, str]] = []
    baseline: set[tuple[str, str]] = set()
    with (run / "messages.jsonl").open(encoding="utf-8") as lines:
        for line in lines:
            message = json.loads(line)
            head = message["request_header"]
            _, target, _ = split_raw(head)
            values = request_values(target, message["request_body"])
            rule = _SCAN_ID.search(head)
            if rule is None:
                baseline.update(values)
                counts["zap baseline requests"] += 1
                continue
            counts[f"zap rule {rule.group(1)} requests"] += 1
            for name, value in values:
                tagged.append((int(message["id"]), rule.group(1), name, value))
    entries = []
    for message_id, rule, name, value in tagged:
        if (name, value) in baseline:
            counts["zap values equal to a baseline value"] += 1
        elif rule in ZAP_LABELS:
            entries.append(Entry(ZAP_LABELS[rule], "zap", f"rule {rule}: {name}", message_id, value))
        else:
            counts["zap values from excluded rules"] += 1
    return entries


def sqlmap_entries(run: Path, counts: Counter[str]) -> list[Entry]:
    """Rules 1, 3 and 4 for the sqlmap run: request #1 of each file is sqlmap's untouched
    template, so its values are the baseline."""
    entries = []
    for path in sorted(run.glob("traffic-*.txt")):
        text = path.read_text(encoding="utf-8", errors="replace")
        requests = re.findall(r"HTTP request \[#(\d+)\]:\n(.*?)\n\nHTTP response", text, re.DOTALL)
        baseline: set[tuple[str, str]] = set()
        for number, raw in requests:
            _, target, body = split_raw(raw)
            values = request_values(target, body)
            counts["sqlmap requests"] += 1
            if number == "1":
                baseline.update(values)
                continue
            for name, value in values:
                if (name, value) in baseline:
                    counts["sqlmap values equal to the template"] += 1
                elif _SQLMAP_PROTECTION_CHECK.search(value):
                    counts["sqlmap protection-check values"] += 1
                else:
                    where = f"{path.stem}: {name}"
                    entries.append(Entry("sql_injection", "sqlmap", where, int(number), value))
    return entries


def walkthrough_entries(history: Path, counts: Counter[str]) -> list[Entry]:
    """Rules 1 to 3 for the demo walk-through: every value harmless, secret fields left out."""
    if not history.exists():
        counts["walkthrough missing"] += 1
        return []
    entries = []
    root = ET.parse(history).getroot()  # noqa: S314 (our own redacted Burp export)
    for number, item in enumerate(root.findall("item"), start=1):
        found = item.find("request")
        if found is None or not found.text:
            continue
        raw = found.text
        if found.get("base64") == "true":
            raw = base64.b64decode(raw).decode("utf-8", errors="replace")
        _, target, body = split_raw(raw)
        counts["walkthrough requests"] += 1
        for name, value in request_values(target, body):
            if any(is_secret(part) for part in re.split(r"[.\[\]]", name) if part):
                counts["walkthrough secret fields left out"] += 1
            else:
                entries.append(Entry(HARMLESS, "walkthrough", name, number, value))
    return entries


# --- Building ---------------------------------------------------------------------------------


def build(out: Path) -> dict:
    """Every rule, in order; writes field.jsonl, summary.json, and SHA256SUMS to `out`."""
    counts: Counter[str] = Counter()
    entries = zap_entries(ZAP_RUN, counts) + sqlmap_entries(SQLMAP_RUN, counts)
    entries += walkthrough_entries(WALKTHROUGH, counts)
    counts["collected"] = len(entries)

    # Rule 5: duplicates, then the per-type limit.
    entries, dropped = remove_duplicates(entries)
    counts["duplicates removed"] = dropped
    # Rule 6: leave out what the patterns were tuned on.
    with TUNING.open(encoding="ascii") as lines:
        tuned = {normalize(json.loads(line)["text"]) for line in lines if line.strip()}
    kept = [entry for entry in entries if entry.norm not in tuned]
    counts["equal to a tuning entry"] = len(entries) - len(kept)
    entries = sample(kept, LIMIT, SEED)

    rows = []
    per_label: Counter[str] = Counter()
    per_source: Counter[str] = Counter()
    for entry in sorted(entries, key=lambda e: e.order):
        per_label[entry.label] += 1
        per_source[f"{entry.label} {entry.source}"] += 1
        rows.append(
            {
                "id": f"field-{entry.label}-{per_label[entry.label]:05d}",
                "label": entry.label,
                "source": entry.source,
                "field": entry.file,
                "request": entry.line,
                "text": entry.text,
            }
        )

    out.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(row, ensure_ascii=True, sort_keys=True) for row in rows]
    (out / "field.jsonl").write_text("".join(line + "\n" for line in lines), encoding="ascii", newline="\n")
    summary = {
        "runs": {"zap": ZAP_RUN.name, "sqlmap": SQLMAP_RUN.name, "walkthrough": WALKTHROUGH.exists()},
        "seed": SEED,
        "limit": LIMIT,
        "steps": dict(sorted(counts.items())),
        "entries": dict(sorted(per_label.items())),
        "entries_by_source": dict(sorted(per_source.items())),
        "zap_labels": ZAP_LABELS,
        "zap_excluded": ZAP_EXCLUDED,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")
    sums = [f"{hashlib.sha256((out / n).read_bytes()).hexdigest()}  {n}" for n in OUTPUTS]
    (out / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8", newline="\n")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="rebuild in a scratch folder and compare")
    args = parser.parse_args(argv)
    if args.check:
        with tempfile.TemporaryDirectory() as scratch:
            build(Path(scratch))
            fresh = (Path(scratch) / "SHA256SUMS").read_text(encoding="utf-8")
            same = fresh == (OUT / "SHA256SUMS").read_text(encoding="utf-8")
        print("field set matches its sources" if same else "field set differs from a fresh build")
        return 0 if same else 1
    summary = build(OUT)
    print(json.dumps(summary["entries"], indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
