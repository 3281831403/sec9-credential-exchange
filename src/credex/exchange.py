"""Credential exchange between trust domains.

A token blob is laid out as

    issuer (4 ascii) | subject (8 ascii) | audience (fixed width, zero padded)
    | issued (4, big endian) | expires (4, big endian) | scope mask (1)

Scope names map to single bits and the reserved high bits stay clear.  An
exchange walks parse, audience, issuer, window and scope; the full flow adds
settle, which mints the exchanged credential only after those five checks
pass.  A refusal keeps the stage list at the stages already walked and hands
back no scope mask and no credential.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid exchange object"

PROFILES = {
    "internal": {"aud_len": 8, "max_scope": 3},
    "federated": {"aud_len": 16, "max_scope": 2},
}
DEFAULT_PROFILE = "internal"
SCOPES = ("read", "write", "admin", "audit")
TRUST = {"internal": ("acme",), "federated": ("acme", "globex")}
CORE_STAGES = ("parse", "audience", "issuer", "window", "scope")
STAGE_ORDER = CORE_STAGES + ("settle",)
MAX_TIME = 0xFFFFFFFF
FIXED = (4, 8, 4, 4, 1)


def _digest(label, data):
    return hashlib.sha256(label + b"|" + bytes(data)).digest()


def _profile(name):
    if name not in PROFILES:
        raise ValueError(ERROR)
    return PROFILES[name]


def _profile_for_len(length):
    for name, entry in PROFILES.items():
        if FIXED[0] + FIXED[1] + entry["aud_len"] + FIXED[2] + FIXED[3] + FIXED[4] == length:
            return name
    raise ValueError(ERROR)


def _mask(names):
    total = 0
    for name in names:
        if name not in SCOPES:
            raise ValueError(ERROR)
        total |= 1 << SCOPES.index(name)
    return total


def _names(mask):
    if mask & ~0x0F:
        raise ValueError(ERROR)
    return [name for bit, name in enumerate(SCOPES) if mask & (1 << bit)]


def _pad(text, width):
    if len(text) < 1 or len(text) > width or b"\x00" in text:
        raise ValueError(ERROR)
    return text.ljust(width, b"\x00")


def _unpad(field):
    text = field.rstrip(b"\x00")
    if not text:
        raise ValueError(ERROR)
    try:
        return text.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(ERROR) from exc


def _fail(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(CORE_STAGES[: CORE_STAGES.index(stage) + 1])
    # A refusal never leaks the presented token's mask, names or window.
    result["mask"] = None
    result["scopes"] = None
    result["expires"] = None
    return result


def describe(profile=DEFAULT_PROFILE):
    """Report the audience width, scope budget and blob length of a profile."""
    entry = _profile(profile)
    return {
        "profile": profile,
        "aud_len": entry["aud_len"],
        "max_scope": entry["max_scope"],
        "token_len": FIXED[0] + FIXED[1] + entry["aud_len"] + FIXED[2] + FIXED[3] + FIXED[4],
    }


def encode_token(token, profile=DEFAULT_PROFILE):
    """Write a token blob, refusing audiences wider than the profile allows."""
    entry = _profile(profile)
    issuer = _pad(str(token["issuer"]).encode("ascii"), 4)
    subject = _pad(str(token["subject"]).encode("ascii"), 8)
    audience = _pad(str(token["audience"]).encode("ascii"), entry["aud_len"])
    issued = int(token["issued"])
    expires = int(token["expires"])
    if not 0 <= issued <= MAX_TIME or not 0 <= expires <= MAX_TIME:
        raise ValueError(ERROR)
    if expires <= issued:
        raise ValueError(ERROR)
    mask = _mask(token["scopes"])
    if len(_names(mask)) > entry["max_scope"]:
        raise ValueError(ERROR)
    return (
        issuer
        + subject
        + audience
        + issued.to_bytes(4, "big")
        + expires.to_bytes(4, "big")
        + bytes([mask])
    )


def decode_token(blob):
    """Read a token blob, refusing reserved scope bits and bad windows."""
    data = bytes(blob)
    profile = _profile_for_len(len(data))
    entry = PROFILES[profile]
    iss = _unpad(data[0:4])
    subject = _unpad(data[4:12])
    cut = 12 + entry["aud_len"]
    audience = _unpad(data[12:cut])
    issued = int.from_bytes(data[cut : cut + 4], "big")
    expires = int.from_bytes(data[cut + 4 : cut + 8], "big")
    mask = data[cut + 8]
    if expires <= issued:
        raise ValueError(ERROR)
    return {
        "profile": profile,
        "issuer": iss,
        "subject": subject,
        "audience": audience,
        "issued": issued,
        "expires": expires,
        "mask": mask,
        "scopes": _names(mask),
    }


def mint(issuer, subject, audience, now, ttl=600, scopes=("read",),
         profile=DEFAULT_PROFILE):
    """Build a token dictionary whose window starts at the given second."""
    _profile(profile)
    if int(ttl) < 1 or not 0 <= int(now) <= MAX_TIME - int(ttl):
        raise ValueError(ERROR)
    return {
        "issuer": issuer,
        "subject": subject,
        "audience": audience,
        "issued": int(now),
        "expires": int(now) + int(ttl),
        "scopes": list(scopes),
        "profile": profile,
    }


def downgrade(granted, requested):
    """Return the requested mask, refusing anything outside the granted set."""
    have = _mask(granted)
    want = _mask(requested)
    if want & ~have:
        raise ValueError(ERROR)
    return want


def exchange(token, request, profile=DEFAULT_PROFILE, now=0):
    """Check a presented token against one exchange request."""
    _profile(profile)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "mask": None,
        "scopes": None,
        "expires": None,
        "profile": profile,
    }
    try:
        audience = str(request["audience"])
        requested = _mask(list(request["scopes"]))
        stamp = int(now)
        token_audience = str(token["audience"])
        issuer = str(token["issuer"])
        issued = int(token["issued"])
        expires = int(token["expires"])
        granted = _mask(token["scopes"])
    except (KeyError, TypeError, ValueError):
        return _fail(result, "parse", "malformed_request")
    if not 0 <= stamp <= MAX_TIME:
        return _fail(result, "parse", "malformed_request")
    if audience != token_audience:
        return _fail(result, "audience", "audience_mismatch")
    if issuer not in TRUST[profile]:
        return _fail(result, "issuer", "untrusted_issuer")
    if stamp < issued or stamp >= expires:
        return _fail(result, "window", "outside_window")
    if requested & ~granted:
        return _fail(result, "scope", "scope_escalation")
    result["state"] = "exchanged"
    result["stage"] = "scope"
    result["stages"] = list(CORE_STAGES)
    result["mask"] = requested
    result["scopes"] = _names(requested)
    result["expires"] = expires
    return result


def run_exchange(token, request, profile=DEFAULT_PROFILE, now=0):
    """Run the five checks and settle the exchanged credential."""
    _profile(profile)
    core = exchange(token, request, profile, now)
    verdict = dict(core)
    verdict["credential"] = None
    if core["state"] != "exchanged":
        return verdict
    verdict["state"] = "accepted"
    verdict["stage"] = "settle"
    verdict["stages"] = list(STAGE_ORDER)
    body = encode_token(token, profile) + bytes([core["mask"]])
    verdict["credential"] = _digest(b"credex-credential", body)[:16]
    return verdict