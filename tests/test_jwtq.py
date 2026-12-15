import base64
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout

from jwtq.cli import main
from jwtq.core import JWTError, check, describe_times, parse, sign, verify

SECRET = "test-secret-for-unit-tests"
PAYLOAD = {"sub": "1234567890", "name": "Ada Lovelace", "iat": 1516239022,
           "exp": 1516242622}
# The well-known jwt.io demo token, signed with "your-256-bit-secret".
DEMO = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")


def b64(obj) -> str:
    raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def run_cli(argv, stdin=""):
    out, err = io.StringIO(), io.StringIO()
    old_stdin = __import__("sys").stdin
    __import__("sys").stdin = io.StringIO(stdin)
    try:
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
    finally:
        __import__("sys").stdin = old_stdin
    return code, out.getvalue(), err.getvalue()


class ParseTests(unittest.TestCase):
    def test_demo_token(self):
        token = parse(DEMO)
        self.assertEqual(token.header, {"alg": "HS256", "typ": "JWT"})
        self.assertEqual(token.payload["name"], "John Doe")
        self.assertEqual(token.payload["iat"], 1516239022)

    def test_bearer_prefix_and_whitespace(self):
        self.assertEqual(parse(f"  Bearer {DEMO}\n").payload["sub"], "1234567890")

    def test_wrong_segment_count(self):
        for bad in ("abc", "a.b", "a.b.c.d", ""):
            with self.assertRaises(JWTError):
                parse(bad)

    def test_bad_base64(self):
        with self.assertRaises(JWTError):
            parse("!!!.eyJhIjoxfQ.sig")

    def test_non_json_payload(self):
        with self.assertRaises(JWTError):
            parse(f"{b64({'alg': 'HS256'})}.{b64(b'not json')}.sig")

    def test_non_object_payload(self):
        with self.assertRaises(JWTError):
            parse(f"{b64({'alg': 'HS256'})}.{b64([1, 2])}.sig")

    def test_unsigned_token_parses(self):
        token = parse(f"{b64({'alg': 'none'})}.{b64({'sub': 'x'})}.")
        self.assertEqual(token.signature, b"")


class CheckTests(unittest.TestCase):
    def problems(self, payload, header=None, now=1_700_000_000, **kw):
        token = parse(sign(payload, SECRET) if header is None else
                      f"{b64(header)}.{b64(payload)}.")
        return check(token, now=now, **kw)

    def test_healthy_token(self):
        self.assertEqual(
            self.problems({"iat": 1_699_999_000, "exp": 1_700_003_600}), [])

    def test_expired(self):
        problems = self.problems({"exp": 1_600_000_000})
        self.assertEqual(len(problems), 1)
        self.assertIn("expired", problems[0])

    def test_expired_within_leeway(self):
        self.assertEqual(
            self.problems({"exp": 1_699_999_990}, leeway=60), [])

    def test_missing_exp(self):
        self.assertIn("never expires", self.problems({"sub": "x"})[0])

    def test_not_yet_valid(self):
        problems = self.problems({"nbf": 1_700_003_600, "exp": 1_700_007_200})
        self.assertIn("not valid before", problems[0])

    def test_future_iat(self):
        problems = self.problems({"iat": 1_700_003_600, "exp": 1_700_007_200})
        self.assertIn("in the future", problems[0])

    def test_alg_none_flagged(self):
        problems = self.problems({"exp": 1_700_003_600}, header={"alg": "none"})
        self.assertTrue(any("unsigned" in p for p in problems))

    def test_non_numeric_time_claim(self):
        problems = self.problems({"exp": "tomorrow"})
        self.assertTrue(any("not a number" in p for p in problems))

    def test_describe_times(self):
        times = describe_times(PAYLOAD)
        self.assertEqual(times["iat"], "2018-01-18T01:30:22Z")
        self.assertEqual(describe_times({"sub": "x"}), {})


class SignVerifyTests(unittest.TestCase):
    def test_round_trip_all_algs(self):
        for alg in ("HS256", "HS384", "HS512"):
            token = parse(sign(PAYLOAD, SECRET, alg=alg))
            self.assertTrue(verify(token, SECRET))
            self.assertFalse(verify(token, "wrong-secret"))

    def test_demo_token_verifies(self):
        self.assertTrue(verify(parse(DEMO), "your-256-bit-secret"))
        self.assertFalse(verify(parse(DEMO), SECRET))

    def test_tampered_payload_fails(self):
        head, _, sig = sign(PAYLOAD, SECRET).split(".")
        forged = parse(f"{head}.{b64({**PAYLOAD, 'name': 'Mallory'})}.{sig}")
        self.assertFalse(verify(forged, SECRET))

    def test_unsupported_alg_rejected(self):
        token = parse(f"{b64({'alg': 'RS256'})}.{b64(PAYLOAD)}.AAAA")
        with self.assertRaises(JWTError):
            verify(token, SECRET)
        with self.assertRaises(JWTError):
            sign(PAYLOAD, SECRET, alg="RS256")


class CliTests(unittest.TestCase):
    def test_decode(self):
        code, out, _ = run_cli(["decode", DEMO])
        self.assertEqual(code, 0)
        self.assertIn('"John Doe"', out)
        self.assertIn("iat: 2018-01-18T01:30:22Z", out)

    def test_decode_json_and_claim(self):
        code, out, _ = run_cli(["decode", "--json", DEMO])
        self.assertEqual(json.loads(out)["payload"]["sub"], "1234567890")
        code, out, _ = run_cli(["decode", "--claim", "name", DEMO])
        self.assertEqual((code, out.strip()), (0, "John Doe"))
        code, _, _ = run_cli(["decode", "--claim", "missing", DEMO])
        self.assertEqual(code, 1)

    def test_decode_from_stdin(self):
        code, out, _ = run_cli(["decode", "--payload-only"], stdin=DEMO + "\n")
        self.assertEqual(code, 0)
        self.assertNotIn("header:", out)

    def test_check_exit_codes(self):
        fresh = sign({"exp": 1_700_003_600}, SECRET)
        code, out, _ = run_cli(["check", "--now", "1700000000", fresh])
        self.assertEqual(code, 0)
        code, out, _ = run_cli(["check", "--now", "1800000000", fresh])
        self.assertEqual(code, 1)
        self.assertIn("expired", out)

    def test_verify_exit_codes(self):
        token = sign(PAYLOAD, SECRET)
        self.assertEqual(run_cli(["verify", "--secret", SECRET, token])[0], 0)
        self.assertEqual(run_cli(["verify", "--secret", "nope", token])[0], 1)
        self.assertEqual(run_cli(["verify", token])[0], 2)  # no secret

    def test_sign_then_verify(self):
        code, out, _ = run_cli(
            ["sign", "--payload", '{"sub": "u1"}', "--secret", SECRET,
             "--iat", "--exp-in", "3600"])
        self.assertEqual(code, 0)
        token = parse(out.strip())
        self.assertTrue(verify(token, SECRET))
        self.assertEqual(token.payload["exp"] - token.payload["iat"], 3600)

    def test_sign_rejects_bad_payload(self):
        code, _, err = run_cli(
            ["sign", "--payload", "[1,2]", "--secret", SECRET])
        self.assertEqual(code, 2)
        self.assertIn("JSON object", err)

    def test_malformed_token_exit_2(self):
        code, _, err = run_cli(["decode", "not-a-jwt"])
        self.assertEqual(code, 2)
        self.assertIn("3 dot-separated", err)


if __name__ == "__main__":
    unittest.main()
