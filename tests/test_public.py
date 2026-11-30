"""Public smoke tests for the Digital Credentials presentation flow."""

from __future__ import annotations

import pytest

from dvc import advance, parse_credential, parse_request, present, revoke, summary, trust

NONCE = "0123456789abcdef0123456789abcdef"
OTHER = "fedcba9876543210fedcba9876543210"
ISSUER = "https://issuer.example"
SIG = "ab" * 32

REQ = f"https://rp.example|format=sd-jwt|fields=name,dob|nonce={NONCE}"
CRED = f"https://issuer.example|format=sd-jwt|exp=1700|nonce={NONCE}|fields=name,dob,email|sig={SIG}"


def _state():
    return {"trusted": [ISSUER], "used": {}, "presentations": {}}


def test_request_grammar_and_folding() -> None:
    request = parse_request(
        f"HTTPS://Rp.Example:443|format=SD-JWT|fields=Name, DOB,name|nonce={NONCE.upper()}|ttl=120"
    )
    assert request["origin"] == "https://rp.example"
    assert request["format"] == "sd-jwt"
    assert request["fields"] == ("dob", "name")
    assert request["nonce"] == NONCE
    assert request["ttl"] == 120
    assert request["warnings"] == []
    slow = parse_request(f"https://rp.example|format=mdoc|fields=name|nonce={NONCE}|ttl=9999")
    assert slow["ttl"] == 300
    assert slow["warnings"] == ["ttl-invalid"]
    with pytest.raises(ValueError):
        parse_request("https://rp.example|format=sd-jwt|fields=name|nonce=" + "0" * 16)


def test_credential_grammar_and_signature() -> None:
    credential = parse_credential(
        f"HTTPS://Issuer.Example:443|format=sd-jwt|exp=1700|nonce={NONCE}|fields=DOB,Name|sig={SIG.upper()}"
    )
    assert credential["issuer"] == ISSUER
    assert credential["fields"] == ("dob", "name")
    assert credential["signature"] == SIG
    assert credential["expires_at"] == 1700
    assert credential["warnings"] == []
    with pytest.raises(ValueError):
        parse_credential(
            f"https://issuer.example|format=sd-jwt|exp=1700|nonce={NONCE}|fields=name|sig=" + "ab" * 16
        )


def test_presentation_binds_issuer_format_and_nonce() -> None:
    state = _state()
    stranger = {"trusted": [], "used": {}, "presentations": {}}
    assert present(stranger, CRED, REQ, 1000)["codes"] == ["unknown-issuer"]
    wrong_format = cred_with("format=mdoc")
    assert present(state, wrong_format, REQ, 1000)["codes"] == ["format-mismatch"]
    wrong_nonce = cred_with(f"nonce={OTHER}")
    assert present(state, wrong_nonce, REQ, 1000)["codes"] == ["nonce-mismatch"]
    accepted = present(state, CRED, REQ, 1000)
    assert accepted["codes"] == []
    assert accepted["disclosed"] == ("dob", "name")
    assert accepted["state"]["used"] == {NONCE: 87400}
    assert accepted["state"]["presentations"] == {ISSUER: 1}


def test_presentation_checks_expiry_disclosure_and_replay() -> None:
    state = _state()
    assert present(state, CRED, REQ, 1701)["codes"] == ["credential-expired"]
    assert present(state, CRED, REQ, 1700)["codes"] == []
    narrow = f"https://rp.example|format=sd-jwt|fields=dob,name,phone|nonce={NONCE}"
    assert present(state, CRED, narrow, 1000)["codes"] == ["insufficient-disclosure"]
    accepted = present(state, CRED, REQ, 1000)
    replay = present(accepted["state"], CRED, REQ, 1010)
    assert replay["codes"] == ["replay"]
    assert replay["state"] == accepted["state"]


def test_trust_revoke_advance_and_summary() -> None:
    empty = {"trusted": [], "used": {}, "presentations": {}}
    added = trust(empty, "HTTPS://Issuer.Example:443")
    assert added["codes"] == []
    assert added["issuer"] == ISSUER
    assert added["state"]["trusted"] == [ISSUER]
    assert trust(added["state"], ISSUER)["state"] == added["state"]
    accepted = present(added["state"], CRED, REQ, 1000)
    assert summary(accepted["state"]) == {"trusted": 1, "used": 1, "presentations": {ISSUER: 1}}
    assert present(accepted["state"], CRED, REQ, 1010)["codes"] == ["replay"]
    revoked = revoke(accepted["state"], NONCE)
    assert revoked["state"]["used"] == {}
    assert present(revoked["state"], CRED, REQ, 1010)["codes"] == []
    assert advance(accepted["state"], 1000 + 86400)["dropped"] == ()
    assert advance(accepted["state"], 1000 + 86401)["dropped"] == (NONCE,)


def cred_with(override: str) -> str:
    head, _, tail = CRED.partition("|")
    parts = [head] + [part for part in tail.split("|")]
    field = override.split("=", 1)[0]
    rebuilt = []
    for part in parts:
        if part.split("=", 1)[0] == field:
            rebuilt.append(override)
        else:
            rebuilt.append(part)
    return "|".join(rebuilt)