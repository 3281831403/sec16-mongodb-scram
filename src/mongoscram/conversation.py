"""MongoDB SCRAM conversation: parse, negotiate, exchange, proof, final."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re

ERROR = "invalid scram conversation"
MECHANISMS = ("SCRAM-SHA-256", "SCRAM-SHA-1")
STAGES = ("parse", "negotiate", "exchange", "proof", "final")
MIN_WIRE = 7
MIN_ROUNDS = 1
MAX_ROUNDS = 3
MIN_ITER = 4096
MAX_ITER = 1048576
MIN_SALT = 8
MAX_SALT = 64
MIN_NONCE = 8
MAX_NONCE = 64
MAX_TOTAL_NONCE = 128
MAX_USER = 32
MAX_PAYLOAD = 512
MAX_DB = 63
MAX_CONVERSATION = 2147483647
DB = re.compile(r"^[A-Za-z0-9_-]{1,63}$")
USER = re.compile(r"^[A-Za-z0-9._@-]{1,32}$")
B64 = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
PRINT = re.compile(r"^[\x21-\x7e]+$")
DIGESTS = {MECHANISMS[0]: (hashlib.sha256, 32), MECHANISMS[1]: (hashlib.sha1, 20)}
SPEC_KEYS = ("supported", "wire", "auth_source", "conversation_id")
CHALLENGE_KEYS = ("salt", "iterations", "server_nonce")
START_KEYS = ("mechanism", "payload", "db")
CONTINUE_KEYS = ("conversationId", "payload")
BUNDLE_KEYS = ("start", "spec", "challenge", "follow", "password", "rounds")


def _fail():
    raise ValueError(ERROR)


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _b64(value, low, high):
    if not isinstance(value, str) or B64.match(value) is None:
        _fail()
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        _fail()
    if not low <= len(raw) <= high:
        _fail()
    if base64.b64encode(raw).decode("ascii") != value:
        _fail()
    return raw


def _xor(left, right):
    return bytes(one ^ other for one, other in zip(left, right))


def profile():
    """Report conversation vocabulary and the message budgets."""
    return {
        "stages": list(STAGES),
        "mechanisms": list(MECHANISMS),
        "min_wire": MIN_WIRE,
        "rounds": {"min": MIN_ROUNDS, "max": MAX_ROUNDS},
        "iterations": {"min": MIN_ITER, "max": MAX_ITER},
        "salt_bytes": {"min": MIN_SALT, "max": MAX_SALT},
        "max_payload": MAX_PAYLOAD,
        "commands": ["saslStart", "saslContinue"],
    }


def _rejected(stage, reason, user=None, mechanism=None):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: index + 1]),
        "reason": reason,
        "user": user,
        "mechanism": mechanism,
        "conversation_id": 0,
        "weak": False,
        "audit": [],
    }


def parse_start(command):
    """Decode saslStart into the client-first message."""
    _mapping(command, START_KEYS)
    mechanism = command["mechanism"]
    if mechanism not in MECHANISMS:
        _fail()
    db = command["db"]
    if not isinstance(db, str) or DB.match(db) is None:
        _fail()
    raw = _b64(command["payload"], 8, MAX_PAYLOAD)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        _fail()
    flag, sep, rest = text.partition(",")
    if not sep or flag != "n":
        _fail()
    authzid, sep, bare = rest.partition(",")
    if not sep or authzid:
        _fail()
    parts = bare.split(",")
    if len(parts) != 2:
        _fail()
    if not parts[0].startswith("n=") or not parts[1].startswith("r="):
        _fail()
    user = parts[0][2:]
    if USER.match(user) is None:
        _fail()
    nonce = parts[1][2:]
    if PRINT.match(nonce) is None or not MIN_NONCE <= len(nonce) <= MAX_NONCE:
        _fail()
    return {
        "stage": "parse",
        "stages": [STAGES[0]],
        "mechanism": mechanism,
        "db": db,
        "header": flag + ",,",
        "bare": bare,
        "user": user,
        "nonce": nonce,
    }


def negotiate(parsed, spec):
    """Pick the mechanism, check the wire version and bind the auth source."""
    if parsed.get("stage") != "parse":
        return parsed
    _mapping(spec, SPEC_KEYS)
    supported = spec["supported"]
    if not isinstance(supported, list) or not 1 <= len(supported) <= 2:
        _fail()
    for item in supported:
        if not isinstance(item, str) or item not in MECHANISMS:
            _fail()
    if len(supported) != len(set(supported)):
        _fail()
    wire = _int(spec["wire"], 0, 32)
    auth_source = spec["auth_source"]
    if not isinstance(auth_source, str) or DB.match(auth_source) is None:
        _fail()
    conversation_id = _int(spec["conversation_id"], 1, MAX_CONVERSATION)
    mechanism = parsed["mechanism"]
    if mechanism not in supported:
        return _rejected("negotiate", "mechanism_unsupported", parsed["user"], mechanism)
    if mechanism == MECHANISMS[0] and wire < MIN_WIRE:
        return _rejected("negotiate", "wire_too_old", parsed["user"], mechanism)
    if parsed["db"] != auth_source:
        return _rejected("negotiate", "auth_source_mismatch", parsed["user"], mechanism)
    weak = mechanism == MECHANISMS[1] and MECHANISMS[0] in supported
    return {
        "state": "negotiated",
        "stage": "negotiate",
        "stages": list(STAGES[:2]),
        "mechanism": mechanism,
        "db": parsed["db"],
        "header": parsed["header"],
        "bare": parsed["bare"],
        "user": parsed["user"],
        "nonce": parsed["nonce"],
        "conversation_id": conversation_id,
        "weak": weak,
        "audit": [],
    }


def exchange(negotiated, challenge):
    """Answer with the server-first payload and the conversation identifier."""
    if negotiated.get("stage") != "negotiate":
        return negotiated
    _mapping(challenge, CHALLENGE_KEYS)
    salt = _b64(challenge["salt"], MIN_SALT, MAX_SALT)
    iterations = _int(challenge["iterations"], MIN_ITER, MAX_ITER)
    server_nonce = challenge["server_nonce"]
    if (
        not isinstance(server_nonce, str)
        or PRINT.match(server_nonce) is None
        or not MIN_NONCE <= len(server_nonce) <= MAX_NONCE
        or "," in server_nonce
    ):
        _fail()
    nonce = negotiated["nonce"] + server_nonce
    if len(nonce) > MAX_TOTAL_NONCE:
        _fail()
    server_first = "r=%s,s=%s,i=%d" % (nonce, challenge["salt"], iterations)
    return {
        "state": "exchanged",
        "stage": "exchange",
        "stages": list(STAGES[:3]),
        "mechanism": negotiated["mechanism"],
        "db": negotiated["db"],
        "header": negotiated["header"],
        "bare": negotiated["bare"],
        "user": negotiated["user"],
        "nonce": nonce,
        "iterations": iterations,
        "salt": salt,
        "server_first": server_first,
        "conversation_id": negotiated["conversation_id"],
        "weak": negotiated["weak"],
        "payload": base64.b64encode(server_first.encode("ascii")).decode("ascii"),
        "audit": [],
    }


def verify(exchanged, continue_cmd, secret):
    """Check the saslContinue proof and sign the server-final payload."""
    if exchanged.get("stage") != "exchange":
        return exchanged
    _mapping(continue_cmd, CONTINUE_KEYS)
    conversation_id = _int(continue_cmd["conversationId"], 1, MAX_CONVERSATION)
    if conversation_id != exchanged["conversation_id"]:
        return _rejected("proof", "conversation_mismatch", exchanged["user"], exchanged["mechanism"])
    raw = _b64(continue_cmd["payload"], 8, MAX_PAYLOAD)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        _fail()
    parts = text.split(",")
    if len(parts) != 3:
        _fail()
    if not parts[0].startswith("c=") or not parts[1].startswith("r=") or not parts[2].startswith("p="):
        _fail()
    digest, size = DIGESTS[exchanged["mechanism"]]
    if parts[0][2:] != base64.b64encode(exchanged["header"].encode("ascii")).decode("ascii"):
        _fail()
    if exchanged["nonce"] != parts[1][2:]:
        return _rejected("proof", "nonce_mismatch", exchanged["user"], exchanged["mechanism"])
    proof = _b64(parts[2][2:], size, size)
    without_proof = "c=%s,r=%s" % (parts[0][2:], parts[1][2:])
    auth_message = "%s,%s,%s" % (exchanged["bare"], exchanged["server_first"], without_proof)
    salted = hashlib.pbkdf2_hmac(
        digest().name, secret.encode("utf-8"), exchanged["salt"], exchanged["iterations"]
    )
    client_key = hmac.new(salted, b"Client Key", digest).digest()
    stored_key = digest(client_key).digest()
    server_key = hmac.new(salted, b"Server Key", digest).digest()
    signature = hmac.new(stored_key, auth_message.encode("ascii"), digest).digest()
    recovered = _xor(proof, signature)
    if not hmac.compare_digest(digest(recovered).digest(), stored_key):
        return _rejected("proof", "bad_proof", exchanged["user"], exchanged["mechanism"])
    server_final = "v=" + base64.b64encode(
        hmac.new(server_key, auth_message.encode("ascii"), digest).digest()
    ).decode("ascii")
    return {
        "state": "accepted",
        "stage": "proof",
        "stages": list(STAGES[:4]),
        "reason": "proof_verified",
        "mechanism": exchanged["mechanism"],
        "db": exchanged["db"],
        "user": exchanged["user"],
        "conversation_id": exchanged["conversation_id"],
        "weak": exchanged["weak"],
        "server_final": server_final,
        "done": True,
        "audit": [],
    }


def finish(verified, rounds):
    """Emit the audit record once saslContinue has been answered."""
    if verified.get("state") != "accepted":
        return verified
    state = dict(verified)
    state["stage"] = "final"
    state["stages"] = list(STAGES)
    state["rounds"] = rounds
    state["audit"] = [
        {
            "user": verified["user"],
            "mechanism": verified["mechanism"],
            "db": verified["db"],
            "weak": verified["weak"],
            "conversation_id": verified["conversation_id"],
            "rounds": rounds,
            "server_final": verified["server_final"],
        }
    ]
    return state


def run_conversation(bundle):
    """Drive parse, negotiate, exchange, proof and final with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("parse", "malformed_bundle")
    rounds = bundle["rounds"]
    try:
        rounds = _int(rounds, MIN_ROUNDS, MAX_ROUNDS)
    except (ValueError, TypeError):
        return _rejected("parse", "too_many_rounds")
    try:
        parsed = parse_start(bundle["start"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("parse", "malformed_start")
    try:
        negotiated = negotiate(parsed, bundle["spec"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("negotiate", "malformed_spec", parsed["user"], parsed["mechanism"])
    if negotiated.get("state") != "negotiated":
        return negotiated
    secret = bundle["password"]
    if not isinstance(secret, str) or not 1 <= len(secret) <= 256:
        return _rejected("exchange", "malformed_password", parsed["user"], parsed["mechanism"])
    try:
        exchanged = exchange(negotiated, bundle["challenge"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("exchange", "malformed_challenge", parsed["user"], parsed["mechanism"])
    try:
        verified = verify(exchanged, bundle["follow"], secret)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("proof", "malformed_continue", parsed["user"], parsed["mechanism"])
    if verified["state"] != "accepted":
        return verified
    return finish(verified, rounds)