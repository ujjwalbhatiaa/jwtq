"""Command-line interface for jwtq."""

from __future__ import annotations

import argparse
import json
import sys
import time

from .core import JWTError, check, describe_times, parse, sign, verify


def _read_token(value: str | None) -> str:
    if value and value != "-":
        return value
    data = sys.stdin.read().strip()
    if not data:
        raise JWTError("no token given (pass one as an argument or on stdin)")
    return data.split()[0]


def _read_secret(args: argparse.Namespace) -> str:
    if getattr(args, "secret_file", None):
        with open(args.secret_file, encoding="utf-8") as fh:
            return fh.read().strip()
    if getattr(args, "secret", None) is not None:
        return args.secret
    raise JWTError("a secret is required: pass --secret or --secret-file")


def _cmd_decode(args: argparse.Namespace) -> int:
    token = parse(_read_token(args.token))
    if args.claim:
        if args.claim not in token.payload:
            print(f"no claim named {args.claim!r}", file=sys.stderr)
            return 1
        value = token.payload[args.claim]
        print(value if isinstance(value, str) else json.dumps(value))
        return 0
    if args.json:
        out = {}
        if not args.payload_only:
            out["header"] = token.header
        if not args.header_only:
            out["payload"] = token.payload
            times = describe_times(token.payload)
            if times:
                out["times_utc"] = times
        print(json.dumps(out, indent=2))
        return 0
    if not args.payload_only:
        print("header:")
        print(json.dumps(token.header, indent=2))
    if not args.header_only:
        print("payload:")
        print(json.dumps(token.payload, indent=2))
        for claim, when in describe_times(token.payload).items():
            print(f"{claim}: {when} (UTC)")
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    token = parse(_read_token(args.token))
    problems = check(token, now=args.now, leeway=args.leeway)
    if problems:
        for problem in problems:
            print(f"problem: {problem}")
        return 1
    print("ok: structure and timing look fine (signature not verified)")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    token = parse(_read_token(args.token))
    if verify(token, _read_secret(args)):
        print("ok: signature is valid")
        return 0
    print("invalid: signature does not match")
    return 1


def _cmd_sign(args: argparse.Namespace) -> int:
    try:
        payload = json.loads(args.payload)
    except json.JSONDecodeError as exc:
        raise JWTError(f"--payload is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise JWTError("--payload must be a JSON object")
    now = int(time.time())
    if args.iat:
        payload.setdefault("iat", now)
    if args.exp_in is not None:
        payload["exp"] = now + args.exp_in
    print(sign(payload, _read_secret(args), alg=args.alg))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="jwtq",
        description="Decode, check, verify, and sign JSON Web Tokens.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("decode", help="show header and payload (no verification)")
    p.add_argument("token", nargs="?", help="the JWT, or - / omit to read stdin")
    p.add_argument("--json", action="store_true", help="emit one JSON object")
    p.add_argument("--header-only", action="store_true")
    p.add_argument("--payload-only", action="store_true")
    p.add_argument("--claim", metavar="NAME", help="print just this payload claim")
    p.set_defaults(func=_cmd_decode)

    p = sub.add_parser("check", help="flag expiry / timing / alg problems")
    p.add_argument("token", nargs="?", help="the JWT, or - / omit to read stdin")
    p.add_argument("--leeway", type=float, default=0,
                   help="seconds of clock-skew tolerance (default 0)")
    p.add_argument("--now", type=float, default=None,
                   help="override 'now' as epoch seconds (for testing)")
    p.set_defaults(func=_cmd_check)

    for name, help_text, func in (
        ("verify", "verify an HS256/HS384/HS512 signature", _cmd_verify),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("token", nargs="?", help="the JWT, or - / omit to read stdin")
        p.add_argument("--secret", help="shared secret (prefer --secret-file)")
        p.add_argument("--secret-file", help="file containing the shared secret")
        p.set_defaults(func=func)

    p = sub.add_parser("sign", help="mint a signed test token")
    p.add_argument("--payload", required=True, help="payload as a JSON object")
    p.add_argument("--secret", help="shared secret (prefer --secret-file)")
    p.add_argument("--secret-file", help="file containing the shared secret")
    p.add_argument("--alg", default="HS256", choices=["HS256", "HS384", "HS512"])
    p.add_argument("--exp-in", type=int, default=None,
                   help="set exp to now + this many seconds")
    p.add_argument("--iat", action="store_true", help="set iat to now if absent")
    p.set_defaults(func=_cmd_sign)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except JWTError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
