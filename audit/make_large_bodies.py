"""Write the oversized sign-in bodies used for the outside audit's D2 and D4 rows.

Why: the audit pastes these into Burp Repeater (right-click, "Paste from file") to check
that huge or awkward requests are refused quickly and the API stays responsive. The files
are megabytes of repeated characters, so the script is kept here instead of the files.

Usage:
    python audit/make_large_bodies.py <output-folder>

It writes three JSON bodies for POST /api/sessions:
    d2-3mb-string.json   a 3 MB email (nginx should refuse it before the API: 413)
    d2-5000-keys.json    5,000 extra keys (the schema refuses extra fields: 422)
    d4-10000-chars.json  a 10,000-character email ending in "!", the shape of input that
                         makes a badly written pattern slow (the email check refuses it: 422)
"""

import json
import pathlib
import sys

# Every body uses a wrong password, so no request could ever sign anyone in.
WRONG_GUESS = "wrong password number one"


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    folder = pathlib.Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)

    # D2: one very long string in a field.
    big = {"email": "a" * 3_000_000 + "@example.com", "password": WRONG_GUESS}
    (folder / "d2-3mb-string.json").write_text(json.dumps(big), encoding="utf-8")

    # D2: thousands of keys the endpoint does not accept.
    many = {"email": "x@example.com", "password": WRONG_GUESS}
    many.update({f"k{i}": i for i in range(5000)})
    (folder / "d2-5000-keys.json").write_text(json.dumps(many), encoding="utf-8")

    # D4: long repeated input of the kind that slows backtracking patterns (ReDoS).
    slow = {"email": "a" * 10_000 + "!", "password": WRONG_GUESS}
    (folder / "d4-10000-chars.json").write_text(json.dumps(slow), encoding="utf-8")

    print(f"wrote 3 bodies to {folder}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
