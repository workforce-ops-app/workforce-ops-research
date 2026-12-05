"""ZAP hook that records every request a scan sends, for the detection field set (#30).

Why: ZAP's reports list only what it found. The field set needs every request it sent,
each labelled with the scan rule that sent it, so the detector can be scored on traffic
its patterns were not built from (backend docs/features/detection.md, "Data and how it
is chosen").

How: run_zap.sh copies this file next to the reports and passes it to ZAP with --hook
when RECORD=1. ZAP calls the two functions below by name:

- zap_started: asks ZAP to add an X-ZAP-Scan-ID header, holding the scan rule's ID, to
  every request of the active scan. That header is how each request gets its label.
- zap_pre_shutdown: after the scan, writes every message ZAP holds to messages.jsonl,
  one request per line (method, URL, request headers and body; the answers are not
  needed and are left out to keep the file small).

This file runs inside the ZAP container, against a local copy only (run_zap.sh refuses
any other target).
"""

import json

# Where the messages go: /zap/wrk is the run's results folder, mounted by run_zap.sh.
OUTPUT = "/zap/wrk/messages.jsonl"
# How many messages to ask ZAP for at a time, so one answer never gets huge.
PAGE = 500


def zap_started(zap, target):
    """Tag every active-scan request with the scan rule that sends it."""
    # The value must be a string: ZAP's API passes every parameter as text.
    zap.ascan.set_option_inject_plugin_id_in_header("true")
    print("recording: active-scan requests carry X-ZAP-Scan-ID")


def zap_pre_shutdown(zap):
    """Write every request ZAP sent or received during the run, one JSON line each."""
    written = 0
    start = 1
    with open(OUTPUT, "w", encoding="utf-8") as out:
        while True:
            # Messages are numbered from 1; ask for the next page until none is left.
            page = zap.core.messages(start=str(start), count=str(PAGE))
            if not page:
                break
            for message in page:
                out.write(
                    json.dumps(
                        {
                            "id": message.get("id"),
                            "request_header": message.get("requestHeader", ""),
                            "request_body": message.get("requestBody", ""),
                        }
                    )
                    + "\n"
                )
                written += 1
            start += PAGE
    print(f"recording: {written} messages written to {OUTPUT}")
