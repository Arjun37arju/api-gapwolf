"""Local-only JWT helpers. Nothing here sends a request or guesses a secret.

* split_jwt  reads the header and payload (it never verifies a signature)
* forge_*    build test tokens that a correct server MUST refuse
"""
import base64
import json


def _b64d(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _b64e(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _encode(obj):
    return _b64e(json.dumps(obj, separators=(",", ":")).encode("utf-8"))


def split_jwt(token):
    """(header, payload, signature_text) for a JWT-shaped token, else None."""
    parts = str(token or "").split(".")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        return None
    try:
        header = json.loads(_b64d(parts[0]))
        payload = json.loads(_b64d(parts[1]))
    except (ValueError, RecursionError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return header, payload, parts[2]


def has_expiry(payload):
    exp = (payload or {}).get("exp")
    return isinstance(exp, (int, float)) and not isinstance(exp, bool)


def forge_alg_none(token, alg_value="none"):
    """Same claims, header says alg=none, empty signature."""
    parsed = split_jwt(token)
    if parsed is None:
        return None
    header, payload, _ = parsed
    header = dict(header, alg=alg_value)
    return _encode(header) + "." + _encode(payload) + "."


def forge_stripped_signature(token):
    """Original header and payload, signature removed."""
    if split_jwt(token) is None:
        return None
    head, body, _ = token.split(".")
    return head + "." + body + "."


def forge_tampered_payload(token, claim, value):
    """Payload changed (one harmless claim added), ORIGINAL signature kept.
    A server that verifies the signature must refuse it."""
    parsed = split_jwt(token)
    if parsed is None:
        return None
    _, payload, signature = parsed
    if not signature:
        return None  # nothing to keep: this token has no signature to test
    head = token.split(".")[0]
    return head + "." + _encode(dict(payload, **{claim: value})) + "." + signature
