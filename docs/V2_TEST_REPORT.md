# v0.2.0 local test and acceptance report

**Result: 58/58 PASS, 0 failures/errors/skips.** Existing legacy 32/32 and v2 26/26. Run `python run_tests.py`. `python run_tests_v2.py` runs v2 only. See `V2_TEST_OUTPUT.txt` for the actual unified log. Runtime Linux x86_64, Python 3.13.5, OpenSSL 3.5.5, SQLite 3.46.1, cryptography 46.0.4, FastAPI 0.128.2, Uvicorn 0.48.0, Pydantic 2.13.5, httpx 0.28.1. All credentials generated in disposable test directories; no live device or production keys.

## Baseline

Retrieved exact GitHub commit content and verified all 25 tracked file Git blob SHAs. See `BASELINE_VERIFICATION.json`. Original 32 tests executed before integration, passed. Original core/cli/tests remain byte-identical; original test runner discovers both suites. Direct clone was blocked by DNS and user-mentioned new attachment did not appear. No remote push, PR or GitHub Actions execution.

## Acceptance mapping

| ID | Test coverage | Local result |
|---|---|---|
| T01 | v1 regression and new v2 direct mode | PASS |
| T02 | Root CA=TRUE/pathLen=1 | PASS |
| T03 | CA-A/B independent keys, common Root, pathLen=0 | PASS |
| T04 | Wrong Root password, wrong Root signature, direct issuer forbidden in intermediate lab; additional CA depth excluded by API/profile | PASS for tested cases |
| T05 | DUT and Peer independent Leaf/chain sets, roles and PoP | PASS |
| T06 | Root passphrase absent, normal Leaf issuance succeeds; new intermediate denied | PASS |
| T07 | External PEM/DER CSR, no private key export | PASS |
| T08 | Substituted/missing intermediate rejected; future Leaf rejected until valid | PASS |
| T09 | REST creates lab, Root, 2 CAs and 2 sets; public bundle | PASS |
| T10 | Authentication, lab scope, invalid request, no body leak | PASS |
| T11 | Concurrent idempotent API issuance/renewal and conflict | PASS |
| T12 | Authorized private export, PEM/DER, denial of external CSR key and unprivileged export | PASS |
| T13 | Second-level validity, absolute times, CA clipping and expiration | PASS |
| T14 | DUT/Peer independent renewal, same/new key | PASS |
| T15 | Issuer generation change, old chain pinning, issuer key reuse | PASS |
| T16 | Leaf/issuer simulated revocation and isolation | PASS |
| T17 | Missing DB/metadata corruption, fail closed | PASS |
| T18 | CSR signature/subject error, wrong private key | PASS |
| T19 | Path traversal, symlink, public bundle secret exclusion; release scanner separately | PASS |
| T20 | OpenAPI/docs HTTP response, CLI version and live HTTP/API+CLI same DB | PASS (browser CDN rendering not tested) |
| T21 | Actual Python ssl/OpenSSL mutually authenticated TLS socketpair, common root/different intermediate, hostname validation and ping/pong | PASS |
| T22 | Repository reopen, preserved sets, orphan rejection, rollback of failed issue | PASS for simulated orphan/error (not power-loss hardware test) |
| T23 | Legacy storage isolated/rejected, legacy direct compatibility | PASS |

Additional tests: untrusted time, missing server SAN, invalid DN length, out-of-range validity timestamp, failed write rollback, live Uvicorn loopback server and non-loopback TLS-required guard. T04 and T08 do not constitute comprehensive malformed-certificate testing; deliberate invalid chain generation is v0.3. T17 does not prove resistance to hostile coordinated DB/file modification. T21 demonstrates TLS interoperability for valid credentials only, not every platform/TLS library. Future acceptance on real DUT/Peer, Windows, Python 3.11, LAN HTTPS, GitHub Actions matrix, physical power-loss, browser Swagger rendering, and complete fault-injection/CRL/OCSP remain untested or later scope.

## Run locally

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe run_tests.py
```

Tests use synthetic passphrases and API tokens exclusively. No output artifacts in distribution ZIP except `artifacts/README.md`.
