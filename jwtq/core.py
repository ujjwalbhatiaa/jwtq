"""Core JWT inspection helpers for jwtq.

Decoding a JWT does not verify it. Verification here covers the HMAC
family (HS256/HS384/HS512) with a shared secret, which is what local
development and test tokens usually use.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone

HMAC_ALGORITHMS = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}

TIME_CLAIMS = ("iat", "nbf", "exp")


class JWTError(ValueError):
    """Raised when a token cannot be parsed."""


@dataclass
class Token:
    header: dict
    payload: dict
    signature: bytes
    signing_input: bytes  # the "header.payload" bytes that get signed
    raw: str


def _b64url_decode(segment: str, what: str) -> bytes:
    if not segment:
        raise JWTError(f"empty {what} segment")
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise JWTError(f"{what} segment is not valid base64url") from exc


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _decode_json_segment(segment: str, what: str) -> dict:
    raw = _b64url_decode(segment, what)
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JWTError(f"{what} segment is not valid JSON") from exc
    if not isinstance(value, dict):
        raise JWTError(f"{what} segment must be a JSON object")
    return value


def parse(token: str) -> Token:
    """Split and decode a JWT without verifying its signature."""
    token = token.strip()
    # Accept a pasted "Bearer <token>" header value.
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise JWTError(
            f"a JWT has 3 dot-separated segments, this has {len(parts)}"
        )
    header = _decode_json_segment(parts[0], "header")
    payload = _decode_json_segment(parts[1], "payload")
    signature = _b64url_decode(parts[2], "signature") if parts[2] else b""
    return Token(
        header=header,
        payload=payload,
        signature=signature,
        signing_input=f"{parts[0]}.{parts[1]}".encode("ascii"),
        raw=token,
    )


def human_time(epoch_seconds: float) -> str:
    """Format a NumericDate claim as an ISO-8601 UTC timestamp."""
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def describe_times(payload: dict) -> dict[str, str]:
    """Human-readable versions of whichever time claims are present."""
    out = {}
    for claim in TIME_CLAIMS:
        value = payload.get(claim)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            out[claim] = human_time(value)
    return out


def check(token: Token, now: float | None = None, leeway: float = 0) -> list[str]:
    """Return a list of problems with the token; empty means it looks fine.

    This checks structure and timing only, not the signature.
    """
    now = time.time() if now is None else now
    problems: list[str] = []

    alg = token.header.get("alg")
    if alg is None:
        problems.append("header has no 'alg'")
    elif isinstance(alg, str) and alg.lower() == "none":
        problems.append("alg is 'none' — the token is unsigned")
    if alg not in (None, "none") and not token.signature:
        problems.append("signature segment is empty")

    payload = token.payload
    for claim in TIME_CLAIMS:
        if claim in payload and not isinstance(payload[claim], (int, float)):
            problems.append(f"'{claim}' is not a number")

    exp = payload.get("exp")
    if exp is None:
        problems.append("no 'exp' claim — the token never expires")
    elif isinstance(exp, (int, float)) and now > exp + leeway:
        problems.append(f"expired at {human_time(exp)}")

    nbf = payload.get("nbf")
    if isinstance(nbf, (int, float)) and now + leeway < nbf:
        problems.append(f"not valid before {human_time(nbf)}")

    iat = payload.get("iat")
    if isinstance(iat, (int, float)) and iat > now + leeway:
        problems.append(f"'iat' is in the future ({human_time(iat)})")

    return problems


def verify(token: Token, secret: str | bytes) -> bool:
    """Verify an HS256/HS384/HS512 signature in constant time."""
    alg = token.header.get("alg")
    digest = HMAC_ALGORITHMS.get(alg) if isinstance(alg, str) else None
    if digest is None:
        raise JWTError(
            f"cannot verify alg {alg!r}; supported: "
            + ", ".join(sorted(HMAC_ALGORITHMS))
        )
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    expected = hmac.new(key, token.signing_input, digest).digest()
    return hmac.compare_digest(expected, token.signature)


def sign(payload: dict, secret: str | bytes, alg: str = "HS256") -> str:
    """Create a signed JWT — handy for minting local test tokens."""
    digest = HMAC_ALGORITHMS.get(alg)
    if digest is None:
        raise JWTError(
            f"cannot sign with alg {alg!r}; supported: "
            + ", ".join(sorted(HMAC_ALGORITHMS))
        )
    header = {"alg": alg, "typ": "JWT"}
    segments = [
        _b64url_encode(json.dumps(header, separators=(",", ":")).encode()),
        _b64url_encode(json.dumps(payload, separators=(",", ":")).encode()),
    ]
    signing_input = ".".join(segments).encode("ascii")
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    signature = hmac.new(key, signing_input, digest).digest()
    return signing_input.decode("ascii") + "." + _b64url_encode(signature)
