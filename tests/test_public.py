"""Public smoke tests for trust domain credential exchange."""

from __future__ import annotations

import pytest

from credex import (
    CORE_STAGES,
    SCOPES,
    decode_token,
    describe,
    downgrade,
    encode_token,
    exchange,
    mint,
    run_exchange,
)


def test_describe_reports_the_profile_budget() -> None:
    internal = describe()
    assert internal["profile"] == "internal"
    assert (internal["aud_len"], internal["max_scope"]) == (8, 3)
    assert internal["token_len"] == 29
    federated = describe("federated")
    assert (federated["aud_len"], federated["max_scope"]) == (16, 2)
    assert federated["token_len"] == 37
    with pytest.raises(ValueError):
        describe("partner")


def test_token_bytes_are_exact_and_reserved_bits_are_refused() -> None:
    token = mint("acme", "alice", "orders", 1000, ttl=600, scopes=("read", "write"))
    blob = encode_token(token)
    assert len(blob) == 29
    decoded = decode_token(blob)
    assert decoded["scopes"] == ["read", "write"]
    assert (decoded["issued"], decoded["expires"]) == (1000, 1600)
    assert encode_token(decoded) == blob
    with pytest.raises(ValueError):
        encode_token(dict(token, audience="very-long-audience"))
    reserved = bytearray(blob)
    reserved[-1] |= 0x10
    with pytest.raises(ValueError):
        decode_token(bytes(reserved))
    with pytest.raises(ValueError):
        decode_token(blob + b"\x00")
    with pytest.raises(ValueError):
        encode_token(dict(token, scopes=SCOPES))


def test_exchange_downgrades_scope_and_walks_five_checks() -> None:
    token = mint("acme", "alice", "orders", 1000, ttl=600, scopes=("read", "write"))
    verdict = exchange(token, {"audience": "orders", "scopes": ["read"]}, now=1200)
    assert verdict["state"] == "exchanged"
    assert verdict["stage"] == "scope"
    assert verdict["stages"] == list(CORE_STAGES)
    assert verdict["scopes"] == ["read"]
    assert verdict["mask"] == 1
    assert verdict["expires"] == 1600
    expired = run_exchange(token, {"audience": "orders", "scopes": ["read"]}, now=1600)
    assert expired["state"] == "rejected"
    assert expired["credential"] is None
    assert expired["stage"] == "window"


def test_window_rejects_both_ends_and_reports_the_stage() -> None:
    token = mint("acme", "alice", "orders", 1000, ttl=600, scopes=("read",))
    request = {"audience": "orders", "scopes": ["read"]}
    late = exchange(token, request, now=1600)
    assert late["state"] == "rejected"
    assert late["stage"] == "window"
    assert late["reason"] == "outside_window"
    assert late["stages"] == ["parse", "audience", "issuer", "window"]
    assert late["mask"] is None and late["scopes"] is None
    early = exchange(token, request, now=999)
    assert early["stage"] == "window"
    assert early["stages"] == ["parse", "audience", "issuer", "window"]


def test_scope_issuer_and_audience_are_all_pinned() -> None:
    token = mint("acme", "alice", "orders", 1000, ttl=600, scopes=("read",))
    escalate = exchange(token, {"audience": "orders", "scopes": ["read", "admin"]}, now=1200)
    assert escalate["state"] == "rejected"
    assert escalate["stage"] == "scope"
    assert escalate["reason"] == "scope_escalation"
    assert escalate["mask"] is None
    with pytest.raises(ValueError):
        downgrade(["read"], ["read", "admin"])
    upper = exchange(
        dict(token, issuer="AcMe"), {"audience": "orders", "scopes": ["read"]}, now=1200
    )
    assert upper["stage"] == "issuer"
    assert upper["reason"] == "untrusted_issuer"
    wide = mint("acme", "alice", "orders-eu", 1000, ttl=600, scopes=("read",))
    foreign = exchange(wide, {"audience": "orders", "scopes": ["read"]}, now=1200)
    assert foreign["stage"] == "audience"
    assert foreign["reason"] == "audience_mismatch"
    settled = run_exchange(token, {"audience": "orders", "scopes": ["read"]}, now=1200)
    assert settled["state"] == "accepted"
    assert settled["stages"][-1] == "settle"