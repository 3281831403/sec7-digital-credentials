"""Digital Credentials: presentation binding, disclosure and replay control.

One presentation walks four ordered stages: the request and the credential are
parsed, the issuer is checked against the trust list, the format and nonce are
bound to the request, and the requested disclosure is returned while the nonce
is burned for one day.  Every refusal leaves the state untouched.
"""

from __future__ import annotations

FORMATS = ("mdoc", "sd-jwt")
REQUEST_PARAMS = ("format", "fields", "nonce", "ttl")
CREDENTIAL_PARAMS = ("format", "exp", "nonce", "fields", "sig")
MAX_TTL = 600
DEFAULT_TTL = 300
NONCE_LEN = 32
SIG_LEN = 64
USED_TTL = 86400
FIELD_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789_-")
_HEX = "0123456789abcdef"


def _valid_host(host):
    if not host or len(host) > 253:
        return False
    for label in host.split("."):
        if not label or len(label) > 63:
            return False
        if any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789-" for ch in label):
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
    return True


def _norm_origin(value):
    if not isinstance(value, str):
        raise ValueError("invalid origin")
    scheme, sep, rest = value.strip().partition("://")
    if not sep or scheme.lower() != "https" or not rest:
        raise ValueError("invalid origin")
    if "?" in rest or "#" in rest:
        raise ValueError("invalid origin")
    authority = rest.split("/", 1)[0]
    if "@" in authority:
        raise ValueError("invalid origin")
    host, colon, port = authority.partition(":")
    host = host.strip(".").lower()
    if not _valid_host(host):
        raise ValueError("invalid origin")
    if colon:
        if not (port.isascii() and port.isdigit()):
            raise ValueError("invalid origin")
        number = int(port)
        if not 0 < number < 65536:
            raise ValueError("invalid origin")
        if number == 443:
            return "https://" + host
        return "https://" + host + ":" + str(number)
    return "https://" + host


def _check_fields(value):
    names = []
    for item in str(value).split(","):
        name = item.strip().lower()
        if not name:
            continue
        if not 1 <= len(name) <= 16 or any(ch not in FIELD_CHARS for ch in name):
            raise ValueError("invalid fields")
        names.append(name)
    if not names:
        raise ValueError("invalid fields")
    return tuple(sorted(set(names)))


def _check_nonce(value):
    text = str(value).strip().lower()
    if len(text) != NONCE_LEN or any(ch not in _HEX for ch in text):
        raise ValueError("invalid nonce")
    return text


def parse_request(raw):
    """Parse ``<origin>|format=..|fields=..|nonce=..|ttl=..``."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("invalid request")
    parts = raw.split("|")
    if len(parts) < 2:
        raise ValueError("invalid request")
    origin = _norm_origin(parts[0])
    seen = {}
    warnings = []
    for part in parts[1:]:
        part = part.strip()
        if not part:
            continue
        field, sep, value = part.partition("=")
        field = field.strip().lower()
        if not sep or not field:
            raise ValueError("invalid request")
        if field not in REQUEST_PARAMS:
            warnings.append("unknown:" + field)
            continue
        if field in seen:
            warnings.append("duplicate:" + field)
            continue
        seen[field] = value.strip()
    for field in ("format", "fields", "nonce"):
        if field not in seen:
            raise ValueError("invalid request")
    if seen["format"].lower() not in FORMATS:
        raise ValueError("invalid request")
    ttl = DEFAULT_TTL
    if "ttl" in seen:
        text = seen["ttl"]
        if text.isascii() and text.isdigit() and 1 <= int(text) <= MAX_TTL:
            ttl = int(text)
        else:
            warnings.append("ttl-invalid")
    return {
        "origin": origin,
        "format": seen["format"].lower(),
        "fields": _check_fields(seen["fields"]),
        "nonce": _check_nonce(seen["nonce"]),
        "ttl": ttl,
        "warnings": sorted(set(warnings)),
    }


def parse_credential(raw):
    """Parse ``<issuer>|format=..|exp=..|nonce=..|fields=..|sig=..``."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("invalid credential")
    parts = raw.split("|")
    if len(parts) < 2:
        raise ValueError("invalid credential")
    issuer = _norm_origin(parts[0])
    seen = {}
    warnings = []
    for part in parts[1:]:
        part = part.strip()
        if not part:
            continue
        field, sep, value = part.partition("=")
        field = field.strip().lower()
        if not sep or not field:
            raise ValueError("invalid credential")
        if field not in CREDENTIAL_PARAMS:
            warnings.append("unknown:" + field)
            continue
        if field in seen:
            warnings.append("duplicate:" + field)
            continue
        seen[field] = value.strip()
    for field in CREDENTIAL_PARAMS:
        if field not in seen:
            raise ValueError("invalid credential")
    stamp = seen["exp"]
    if not (stamp.isascii() and stamp.isdigit()):
        raise ValueError("invalid credential")
    if seen["format"].lower() not in FORMATS:
        raise ValueError("invalid credential")
    signature = seen["sig"].strip().lower()
    if len(signature) != SIG_LEN or any(ch not in _HEX for ch in signature):
        raise ValueError("invalid credential")
    return {
        "issuer": issuer,
        "format": seen["format"].lower(),
        "expires_at": int(stamp),
        "nonce": _check_nonce(seen["nonce"]),
        "fields": _check_fields(seen["fields"]),
        "signature": signature,
        "warnings": sorted(set(warnings)),
    }


def _is_stale(deadline, now):
    return now > deadline


def _check_state(state):
    if not isinstance(state, dict):
        raise ValueError("invalid state")
    if not isinstance(state.get("trusted"), (list, tuple)):
        raise ValueError("invalid state")
    for field in ("used", "presentations"):
        if not isinstance(state.get(field), dict):
            raise ValueError("invalid state")


def _copy(state):
    return {
        "trusted": list(state["trusted"]),
        "used": dict(state["used"]),
        "presentations": dict(state["presentations"]),
    }


def trust(state, issuer):
    """Add one issuer to the trust list; repeating the call is a no-op."""
    _check_state(state)
    origin = _norm_origin(issuer)
    new = _copy(state)
    if origin not in new["trusted"]:
        new["trusted"].append(origin)
        new["trusted"].sort()
    return {"state": new, "codes": [], "issuer": origin}


def present(state, credential, request, now):
    """Validate one presentation and return the disclosed field names."""
    _check_state(state)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    cred = parse_credential(credential) if isinstance(credential, str) else dict(credential)
    req = parse_request(request) if isinstance(request, str) else dict(request)
    issuer = cred["issuer"]
    untouched = _copy(state)
    if issuer not in state["trusted"]:
        return {"state": untouched, "codes": ["unknown-issuer"], "disclosed": ()}
    if cred["format"] != req["format"]:
        return {"state": untouched, "codes": ["format-mismatch"], "disclosed": ()}
    if cred["nonce"] != req["nonce"]:
        return {"state": untouched, "codes": ["nonce-mismatch"], "disclosed": ()}
    if req["nonce"] in state["used"]:
        return {"state": untouched, "codes": ["replay"], "disclosed": ()}
    if now > cred["expires_at"]:
        return {"state": untouched, "codes": ["credential-expired"], "disclosed": ()}
    if not set(req["fields"]).issubset(cred["fields"]):
        return {"state": untouched, "codes": ["insufficient-disclosure"], "disclosed": ()}
    new = _copy(state)
    new["used"][req["nonce"]] = now + USED_TTL
    new["presentations"][issuer] = new["presentations"].get(issuer, 0) + 1
    return {"state": new, "codes": [], "disclosed": tuple(req["fields"])}


def revoke(state, nonce):
    """Forget one burned nonce; an unknown nonce is a silent no-op."""
    _check_state(state)
    key = str(nonce).strip().lower()
    new = _copy(state)
    new["used"].pop(key, None)
    return {"state": new, "codes": []}


def advance(state, now):
    """Drop burned nonces past their retention window; repeats are inert."""
    _check_state(state)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    new = _copy(state)
    dropped = []
    for key in sorted(new["used"]):
        if _is_stale(new["used"][key], now):
            del new["used"][key]
            dropped.append(key)
    return {"state": new, "dropped": tuple(dropped)}


def summary(state):
    """Count trusted issuers, burned nonces and presentations per issuer."""
    _check_state(state)
    return {
        "trusted": len(state["trusted"]),
        "used": len(state["used"]),
        "presentations": {
            key: state["presentations"][key] for key in sorted(state["presentations"])
        },
    }