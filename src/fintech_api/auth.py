from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any


class JwtAuthError(ValueError):
    """Raised when a bearer token fails structural, signature, or expiry checks."""


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def issue_jwt(
    payload: dict[str, Any],
    signing_key: str,
    ttl_seconds: int = 300,
    alg: str = "HS256",
) -> str:
    header = {"alg": alg, "typ": "JWT"}
    claims = {"exp": int(time.time()) + ttl_seconds, **payload}
    head_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    body_b64 = _b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{head_b64}.{body_b64}".encode("ascii")
    if alg == "none":
        return f"{head_b64}.{body_b64}."
    sig = hmac.new(signing_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{head_b64}.{body_b64}.{_b64url_encode(sig)}"


def verify_jwt(token: str, signing_key: str, allow_insecure_none: bool = False) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise JwtAuthError("Malformed JWT token")
    head_b64, body_b64, sig_b64 = parts

    try:
        header = json.loads(_b64url_decode(head_b64))
        claims = json.loads(_b64url_decode(body_b64))
    except Exception as exc:
        raise JwtAuthError("Invalid base64 JSON segment") from exc

    alg = header.get("alg")
    if alg == "none":
        if not allow_insecure_none:
            raise JwtAuthError("Rejected insecure alg=none JWT")
    elif alg != "HS256":
        raise JwtAuthError(f"Unsupported JWT algorithm: {alg}")
    else:
        expected_sig = hmac.new(
            signing_key.encode("utf-8"),
            f"{head_b64}.{body_b64}".encode("ascii"),
            hashlib.sha256,
        ).digest()
        try:
            actual_sig = _b64url_decode(sig_b64)
        except Exception as exc:
            raise JwtAuthError("Malformed JWT signature") from exc
        if not hmac.compare_digest(expected_sig, actual_sig):
            raise JwtAuthError("Invalid JWT signature")

    exp = claims.get("exp")
    if not isinstance(exp, int) or exp < int(time.time()):
        raise JwtAuthError("JWT token expired")
    return claims
