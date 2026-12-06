"""Public acceptance tests for the MongoDB SCRAM conversation exercise."""

from __future__ import annotations

import base64
import hashlib
import hmac

import pytest

from mongoscram import (
    MECHANISMS,
    STAGES,
    exchange,
    finish,
    negotiate,
    parse_start,
    profile,
    run_conversation,
    verify,
)

SALT_BYTES = b"0123456789abcdef"
SALT = base64.b64encode(SALT_BYTES).decode("ascii")
PASSWORD = "correct horse"
NONCE = "clientnonce01srvnonce0001"
SERVER_FIRST = "r=%s,s=%s,i=4096" % (NONCE, SALT)
BARE = "n=alice,r=clientnonce01"
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def first_payload(header="n,,", user="alice", nonce="clientnonce01"):
    text = header + "n=%s,r=%s" % (user, nonce)
    return base64.b64encode(text.encode("ascii")).decode("ascii")


def start(**changes):
    base = {"mechanism": "SCRAM-SHA-256", "payload": first_payload(), "db": "admin"}
    base.update(changes)
    return base


def spec(**changes):
    base = {
        "supported": ["SCRAM-SHA-256", "SCRAM-SHA-1"],
        "wire": 8,
        "auth_source": "admin",
        "conversation_id": 7,
    }
    base.update(changes)
    return base


def challenge(iterations=4096):
    return {"salt": SALT, "iterations": iterations, "server_nonce": "srvnonce0001"}


def continue_cmd(mechanism="SCRAM-SHA-256", nonce=NONCE, password=PASSWORD, conversation=7):
    digest = hashlib.sha256 if mechanism == "SCRAM-SHA-256" else hashlib.sha1
    salted = hashlib.pbkdf2_hmac(digest().name, password.encode(), SALT_BYTES, 4096)
    client_key = hmac.new(salted, b"Client Key", digest).digest()
    stored_key = digest(client_key).digest()
    cbind = base64.b64encode(b"n,,").decode("ascii")
    without = "c=%s,r=%s" % (cbind, nonce)
    auth = "%s,%s,%s" % (BARE, SERVER_FIRST, without)
    signature = hmac.new(stored_key, auth.encode("ascii"), digest).digest()
    proof = bytes(one ^ other for one, other in zip(client_key, signature))
    text = without + ",p=" + base64.b64encode(proof).decode("ascii")
    return {"conversationId": conversation, "payload": base64.b64encode(text.encode()).decode()}


def bundle(**changes):
    base = {
        "start": start(),
        "spec": spec(),
        "challenge": challenge(),
        "follow": continue_cmd(),
        "password": PASSWORD,
        "rounds": 1,
    }
    base.update(changes)
    return base


def test_profile_and_start_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["mechanisms"] == list(MECHANISMS)
    assert front["min_wire"] == 7 and front["max_payload"] == 512

    parsed = parse_start(start())
    assert parsed["stage"] == "parse" and parsed["stages"] == ["parse"]
    assert parsed["user"] == "alice" and parsed["db"] == "admin"
    assert parsed["nonce"] == "clientnonce01" and parsed["header"] == "n,,"

    with pytest.raises(ValueError):
        parse_start(start(mechanism="SCRAM-SHA-512"))
    with pytest.raises(ValueError):
        parse_start(start(db="admin/../x"))

    blob = first_payload()
    shifted = ALPHABET[ALPHABET.index(blob[-2]) + 1]
    with pytest.raises(ValueError):
        parse_start(start(payload=blob[:-2] + shifted + blob[-1]))


def test_negotiation_binds_auth_source_exactly():
    ok = negotiate(parse_start(start()), spec())
    assert ok["state"] == "negotiated" and ok["stages"] == ["parse", "negotiate"]
    assert ok["conversation_id"] == 7 and ok["weak"] is False

    mismatch = negotiate(parse_start(start()), spec(auth_source="other"))
    assert mismatch["reason"] == "auth_source_mismatch" and mismatch["stage"] == "negotiate"

    cased = negotiate(parse_start(start(db="Admin")), spec(auth_source="admin"))
    assert cased["reason"] == "auth_source_mismatch"

    unsupported = negotiate(parse_start(start()), spec(supported=["SCRAM-SHA-1"]))
    assert unsupported["reason"] == "mechanism_unsupported"
    assert unsupported["stages"] == ["parse", "negotiate"]

    with pytest.raises(ValueError):
        negotiate(parse_start(start()), spec(wire=33))


def test_exchange_shape_and_iteration_floor():
    negotiated = negotiate(parse_start(start()), spec())
    out = exchange(negotiated, challenge())
    assert out["state"] == "exchanged" and out["stages"] == ["parse", "negotiate", "exchange"]
    assert out["server_first"] == SERVER_FIRST and out["nonce"] == NONCE
    assert base64.b64decode(out["payload"]).decode("ascii") == SERVER_FIRST

    with pytest.raises(ValueError):
        exchange(negotiated, challenge(iterations=4095))
    with pytest.raises(ValueError):
        exchange(negotiated, challenge(iterations=1))


def test_weak_mechanism_conversation_completes():
    out = run_conversation(bundle(start=start(mechanism="SCRAM-SHA-1"), follow=continue_cmd("SCRAM-SHA-1")))
    assert out["state"] == "accepted" and out["stage"] == "final"
    assert out["stages"] == list(STAGES)
    assert out["weak"] is True and out["audit"][0]["mechanism"] == "SCRAM-SHA-1"
    assert out["server_final"].startswith("v=")

    strong = run_conversation(bundle())
    assert strong["state"] == "accepted" and strong["weak"] is False


def test_conversation_and_nonce_mismatches():
    out = run_conversation(bundle(follow=continue_cmd(conversation=8)))
    assert out["reason"] == "conversation_mismatch" and out["stage"] == "proof"
    assert out["stages"] == list(STAGES[:4]) and out["audit"] == []

    prefix = run_conversation(bundle(follow=continue_cmd(nonce=NONCE[:20])))
    assert prefix["reason"] == "nonce_mismatch"

    bad = run_conversation(bundle(follow=continue_cmd(password="wrong horse")))
    assert bad["reason"] == "bad_proof" and bad["audit"] == []

    exchanged = exchange(negotiate(parse_start(start()), spec()), challenge())
    good = verify(exchanged, continue_cmd(), PASSWORD)
    assert good["state"] == "accepted" and good["done"] is True
    assert finish(good, 2)["audit"][0]["rounds"] == 2