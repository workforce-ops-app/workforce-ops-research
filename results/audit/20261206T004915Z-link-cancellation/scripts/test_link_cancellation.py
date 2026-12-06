"""Reproduction of findings F5 and F6 (old password links survive account changes).

Run from the backend checkout, which provides the app and its security test fixtures:
    PYTHONPATH=. uv run --frozen pytest <this file> -p no:cacheprovider -v --rootdir=.

Each test asserts the CURRENT (vulnerable) behaviour, so a pass means the finding is
reproduced through the real app: sessions, the CSRF check, the company filter, and
authorize(). Once the fix lands, both tests fail, and the backend's own regression tests
take over. The database is the in-memory SQLite the backend's tests use; nothing touches
the demo data.
"""

from tests.security.test_password_links import (  # noqa: F401  (fixtures)
    NEW_PASSWORD,
    _redeem,
    _signs_in,
    _token,
    links,
    shifts,
)
from tests.shift_data import PASSWORD, ShiftSetup

OTHER_PASSWORD = "yet another long passphrase 42"


def test_sec001_old_link_works_after_deactivate_and_reactivate(links: ShiftSetup) -> None:
    # The owner makes a reset link for Ana (an attacker later holds this link).
    token = _token(links, "owner", "ana", "reset")
    owner = links.browser("owner")
    # Ana is deactivated: the link is refused while she is deactivated (expected).
    assert owner.post(f"/api/users/{links.ids['ana']}/deactivate").status_code == 200
    assert _redeem(links, token) == 400
    # Ana is reactivated, back to "invited": the OLD link works again.
    assert owner.post(f"/api/users/{links.ids['ana']}/reactivate").status_code == 200
    assert _redeem(links, token) == 204  # reproduced: should be 400
    assert _signs_in(links, "ana", NEW_PASSWORD)  # the link holder now owns the account


def test_sec002_old_reset_link_works_after_own_password_change(links: ShiftSetup) -> None:
    # The owner makes a reset link for Ana.
    token = _token(links, "owner", "ana", "reset")
    # Ana changes her own password instead (she remembered it, or suspects the link leaked).
    ana = links.browser("ana")
    changed = ana.put(
        "/api/me/password",
        json={"current_password": PASSWORD, "new_password": OTHER_PASSWORD},
    )
    assert changed.status_code in (200, 204), changed.text
    assert _signs_in(links, "ana", OTHER_PASSWORD)
    # The OLD reset link still works and replaces the password she just chose.
    assert _redeem(links, token) == 204  # reproduced: should be 400
    assert _signs_in(links, "ana", NEW_PASSWORD)
    assert not _signs_in(links, "ana", OTHER_PASSWORD)
