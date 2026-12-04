"""Tests for scripts/build_field_dataset.py: where values come from, and how labels are given.

Every test uses small made-up requests in a scratch folder, never the recorded runs, so the
rules are checked without reading the field set itself.
"""

import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from scripts import build_field_dataset as bf


class RequestValuesTest(unittest.TestCase):
    def test_query_path_and_json_body(self):
        values = bf.request_values("/api/people/abc%20d?q=x&empty=", '{"a": "one", "b": {"c": ["two", 3]}}')
        self.assertEqual(
            values,
            [
                ("query.q", "x"),
                ("query.empty", ""),
                ("path.0", "people"),
                ("path.1", "abc d"),
                ("body.a", "one"),
                ("body.b.c[0]", "two"),
            ],
        )

    def test_a_body_that_is_not_json_gives_no_values(self):
        # The detection layer reads only JSON bodies; the field set follows it.
        self.assertEqual(bf.request_values("/pages/x.html", "a=1&b=2"), [])

    def test_secret_names_follow_the_layer_rule(self):
        for name in ("password", "new_password", "X-CSRF-Token", "apiKey", "session_id"):
            with self.subTest(name=name):
                self.assertTrue(bf.is_secret(name))
        for name in ("email", "note", "title"):
            with self.subTest(name=name):
                self.assertFalse(bf.is_secret(name))


def zap_message(number, rule, target, body=""):
    """One line of messages.jsonl, as the recording hook writes it."""
    header = f"POST {target} HTTP/1.1\r\nHost: localhost\r\n"
    if rule is not None:
        header += f"X-ZAP-Scan-ID: {rule}\r\n"
    return json.dumps({"id": str(number), "request_header": header + "\r\n", "request_body": body})


class ZapEntriesTest(unittest.TestCase):
    def setUp(self):
        self.run = Path(tempfile.mkdtemp())

    def entries(self, lines):
        (self.run / "messages.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
        counts = Counter()
        return bf.zap_entries(self.run, counts), counts

    def test_labels_come_from_the_scan_rule_and_baseline_values_drop(self):
        entries, counts = self.entries(
            [
                zap_message(1, None, "/api/a", '{"name": "Ann", "note": "hi"}'),
                zap_message(2, "40018", "/api/a", '{"name": "Ann\' OR 1=1--", "note": "hi"}'),
                zap_message(3, "90020", "/api/a", '{"name": "Ann", "note": ";id"}'),
            ]
        )
        found = sorted((e.label, e.text) for e in entries)
        self.assertEqual(found, [("command_injection", ";id"), ("sql_injection", "Ann' OR 1=1--")])
        self.assertEqual(counts["zap values equal to a baseline value"], 4)  # path a twice, note, name

    def test_excluded_rules_are_left_out(self):
        entries, counts = self.entries([zap_message(1, "7", "/api/a?u=http://example.com/")])
        self.assertEqual(entries, [])
        self.assertEqual(counts["zap values from excluded rules"], 2)  # the path segment and u

    def test_every_mapped_rule_is_an_evaluated_type(self):
        evaluated = {"sql_injection", "xss", "path_traversal", "command_injection", "format_string"}
        self.assertTrue(set(bf.ZAP_LABELS.values()) <= evaluated)
        self.assertFalse(set(bf.ZAP_LABELS) & set(bf.ZAP_EXCLUDED))


class SqlmapEntriesTest(unittest.TestCase):
    def test_the_template_is_the_baseline_and_the_protection_check_drops(self):
        run = Path(tempfile.mkdtemp())
        blocks = [
            ("1", "/api/sessions", '{"email":"a@example.com","password":"wrong"}'),
            ("2", "/api/sessions", '{"email":"a@example.com\' AND 1=1-- x","password":"wrong"}'),
            ("3", "/api/sessions?x=1%20AND%201%3D1%20UNION%20ALL%20SELECT%201%2CNULL%2C%27%3Cscript%3E", ""),
        ]
        text = "".join(
            f"HTTP request [#{n}]:\nPOST {target} HTTP/1.1\nHost: localhost\n\n{body}\n\n"
            f"HTTP response [#{n}] (401 Unauthorized):\nServer: x\n\n{{}}\n\n" + "#" * 20 + "\n\n"
            for n, target, body in blocks
        )
        (run / "traffic-sessions.txt").write_text(text, encoding="utf-8")
        counts = Counter()
        entries = bf.sqlmap_entries(run, counts)
        found = [(e.label, e.text) for e in entries]
        self.assertEqual(found, [("sql_injection", "a@example.com' AND 1=1-- x")])
        self.assertEqual(counts["sqlmap protection-check values"], 1)
        self.assertEqual(counts["sqlmap values equal to the template"], 3)  # password, path x2


class WalkthroughEntriesTest(unittest.TestCase):
    def test_every_value_is_harmless_and_secret_fields_are_left_out(self):
        run = Path(tempfile.mkdtemp())
        lines = [
            {
                "method": "POST",
                "target": "/api/sessions",
                "body": {"email": "a@example.org", "password": "<redacted>"},
            },
            {
                "method": "POST",
                "target": "/api/time-off-requests",
                "body": {"reason": "I'll be at the dentist"},
            },
            {"method": "GET", "target": "/api/announcements?limit=20", "body": None},
        ]
        (run / "requests.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines), encoding="utf-8")
        counts = Counter()
        entries = bf.walkthrough_entries(run, counts)
        found = [(e.label, e.file, e.text) for e in entries]
        self.assertIn(("harmless", "body.reason", "I'll be at the dentist"), found)
        self.assertNotIn("<redacted>", [e.text for e in entries])
        self.assertEqual(counts["walkthrough secret fields left out"], 1)

    def test_a_missing_walkthrough_is_counted_not_fatal(self):
        counts = Counter()
        self.assertEqual(bf.walkthrough_entries(Path(tempfile.mkdtemp()), counts), [])
        self.assertEqual(counts["walkthrough missing"], 1)


if __name__ == "__main__":
    unittest.main()
