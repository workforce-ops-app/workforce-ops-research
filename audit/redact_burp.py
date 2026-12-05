"""Redact a saved Burp Suite HTTP history before it is committed.

Why: Burp's "Save items" file holds every request and answer exactly as sent, including
live session cookies, CSRF tokens, typed passwords, and one-time link tokens. The audit's
evidence must stay readable without handing anyone a way in, so this script replaces
each of those values with "<redacted>" and keeps everything else (methods, paths,
statuses, bodies, timings) as it was.

How: Burp stores each request and response base64-encoded inside an XML file. The script
decodes each one, replaces the secret values with regular expressions, encodes it again,
and writes a new file. The original is never changed. Content-Length headers are left as
recorded, so after redaction they may no longer match the shorter bodies.

Usage:
    python audit/redact_burp.py <saved-history.xml> <redacted-output.xml>

Afterwards the script searches the output for anything that still looks like a secret
and stops with an error if it finds one, so a missed pattern cannot slip into a commit.
"""

import base64
import re
import sys
import xml.etree.ElementTree as ET

# The text that replaces every secret value.
MARK = "<redacted>"

# Each rule: a pattern whose group 1 is the part to keep (the name of the field) and
# whose group 2 is the secret value to replace. They cover where secrets appear in this
# application's traffic.
RULES = [
    # The session cookie, in a request's Cookie header and in an answer's set-cookie.
    re.compile(r"(__Host-session=)([^;\s\r\n]+)"),
    # The CSRF token header the pages send (any letter case).
    re.compile(r"(?i)(x-csrf-token:\s*)([^\r\n]+)"),
    # JSON fields that carry a secret: the CSRF token in the sign-in answer, passwords
    # typed at sign-in, sign-up, re-entry and password change, and a link's token.
    re.compile(r'("(?:csrf_token|password|new_password|current_password|token)"\s*:\s*")([^"]*)'),
    # A setup or reset link in an answer: the token after "#token=".
    re.compile(r"(#token=)([A-Za-z0-9_\-]+)"),
]

# What must never be left in the output: a cookie or token value of real length.
LEFTOVER = re.compile(
    r"__Host-session=(?!<redacted>)[A-Za-z0-9_\-]{20,}"
    r"|(?i:x-csrf-token:\s*)(?!<redacted>)[A-Za-z0-9_\-]{20,}"
    r'|"(?:csrf_token|password|new_password|current_password|token)"\s*:\s*"(?!<redacted>)[^"]+'
    r"|#token=(?!<redacted>)[A-Za-z0-9_\-]{20,}"
)


def redact_text(text: str) -> str:
    """Replace every secret value in one decoded request or response."""
    for rule in RULES:
        text = rule.sub(lambda match: match.group(1) + MARK, text)
    return text


def redact_element(element: ET.Element) -> None:
    """Decode one <request> or <response>, redact it, and store it encoded again."""
    if element.text is None:
        return
    # Burp marks encoded content with base64="true"; plain content is redacted directly.
    if element.get("base64") == "true":
        raw = base64.b64decode(element.text)
        # Latin-1 maps every byte to one character and back, so binary answers (images,
        # fonts) survive the round trip unchanged where no rule matches.
        clean = redact_text(raw.decode("latin-1")).encode("latin-1")
        element.text = base64.b64encode(clean).decode("ascii")
    else:
        element.text = redact_text(element.text)


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    source, target = sys.argv[1], sys.argv[2]

    # Read the whole history; each <item> holds one request and its answer.
    tree = ET.parse(source)  # noqa: S314 (our own Burp export; expat refuses external entities)
    items = tree.getroot().findall("item")
    for item in items:
        for tag in ("request", "response"):
            found = item.find(tag)
            if found is not None:
                redact_element(found)
        # The URL and path can carry a token too (they never should; redact anyway).
        for tag in ("url", "path"):
            found = item.find(tag)
            if found is not None and found.text:
                found.text = redact_text(found.text)

    tree.write(target, encoding="utf-8", xml_declaration=True)

    # Check the result: decode everything again and look for anything left.
    problems = 0
    for item in ET.parse(target).getroot().findall("item"):  # noqa: S314 (the file just written)
        for tag in ("request", "response"):
            found = item.find(tag)
            if found is None or found.text is None:
                continue
            text = found.text
            if found.get("base64") == "true":
                text = base64.b64decode(text).decode("latin-1")
            if LEFTOVER.search(text):
                problems += 1
    if problems:
        print(f"{problems} request(s) or answer(s) still hold something that looks secret")
        return 1
    print(f"redacted {len(items)} items into {target}; no secret left")
    return 0


if __name__ == "__main__":
    sys.exit(main())
