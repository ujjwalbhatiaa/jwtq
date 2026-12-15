# jwtq

Decode, check, verify, and sign JSON Web Tokens (JWTs) from the command
line — without pasting tokens into a website. Pure Python standard
library, no dependencies.

Decoding is not verifying: anyone can read a JWT's payload, so `decode`
and `check` only look at the contents. `verify` checks an
HS256/HS384/HS512 signature against a shared secret (constant-time
comparison), and `sign` mints test tokens for local development.

## Install

```sh
pip install .
```

Or run it straight from the checkout: `python3 -m jwtq ...`

## Usage

```sh
# What's in this token? (iat/exp/nbf are also shown as UTC times)
jwtq decode eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ...

# Paste from the clipboard / a header value instead
pbpaste | jwtq decode
jwtq decode "Bearer eyJ..."

# Just one claim, or machine-readable output
jwtq decode --claim sub "$TOKEN"
jwtq decode --json "$TOKEN"

# Is it expired, not-yet-valid, unsigned, or missing exp? (exit 1 if so)
jwtq check "$TOKEN"
jwtq check --leeway 60 "$TOKEN"     # tolerate 60s of clock skew

# Verify an HMAC signature (prefer a file so the secret stays out of
# your shell history)
jwtq verify --secret-file ./dev-secret.txt "$TOKEN"

# Mint a test token that expires in an hour
jwtq sign --payload '{"sub": "user-1", "role": "admin"}' \
          --secret-file ./dev-secret.txt --iat --exp-in 3600
```

Exit codes: `0` success, `1` a check/verification failed or a claim was
absent, `2` the token or arguments could not be parsed.

## Commands

| Command  | What it does |
|----------|--------------|
| `decode` | Pretty-print header + payload; `--json`, `--header-only`, `--payload-only`, `--claim NAME` |
| `check`  | Flag expired / not-yet-valid / future-`iat` / `alg: none` / missing `exp`; `--leeway`, `--now` |
| `verify` | Verify an HS256/HS384/HS512 signature with `--secret` or `--secret-file` |
| `sign`   | Create a signed token from a JSON payload; `--alg`, `--iat`, `--exp-in SECONDS` |

Tokens can be passed as an argument, as `-`, or on stdin. A leading
`Bearer ` is stripped automatically.

## Library use

```python
from jwtq import parse, check, verify, sign

token = parse(raw)
print(token.payload)
problems = check(token)            # [] means timing/structure look fine
assert verify(token, secret)        # HS256/384/512 only
test_token = sign({"sub": "u1"}, secret)
```

## Tests

```sh
python3 -m unittest discover -s tests
```

## License

MIT — see [LICENSE](LICENSE).
