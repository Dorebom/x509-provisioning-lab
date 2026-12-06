# X.509 Provisioning Lab

## v0.3.0 release candidate RC2 (WS-06)

Runtime, both CLIs, OpenAPI and `/api/v1/health` now report 0.3.0. The 24 certificate fault profiles are opt-in (`X509LAB_ENABLE_FAULTS=1`); normal schema 2 and fault schema 1 are unchanged. See [release candidate guide](docs/V030_WS06_ja.md), [normal API](docs/V2_API.md), [fault API and CLI](docs/V030_WS04_ja.md), [normal quickstart](docs/V2_QUICKSTART_ja.md). The preceding WS-05 FIX02 passed G02 on all four GitHub runners. RC1 passed the four-runner CI and reproducibility gate but a post-merge review identified unvalidated bytes outside ZIP members. RC2 requires exact canonical reserialization of the validated archive snapshot. RC2 is not approved for final publication until independent assessment and the RC2 CI matrix are reviewed. See [RC2 hardening and verification](docs/V030_WS06_RC2_ja.md). Archive bytes are deterministic for identical source bytes: checkout conversion disabled by `.gitattributes`, UTF-8 POSIX path ordering, fixed metadata, ZIP_STORED. Runtime fixture ZIPs are not covered by this source reproducibility promise. Use only in isolated test environments. The following milestones are historical.


## v0.3.0 development — WS-05 FIX02

Native Windows Junction command output is captured as bytes, so localized output cannot fail Python UTF-8 decoding. See [FIX02 report](docs/V030_WS05_FIX02_ja.md). Runtime remains 0.2.2; G02 remains HOLD pending required matrix evidence.

## v0.3.0 development — WS-05 FIX01

Windows integration test portability, isolated Python bytecode caches and real link-guard evidence. See [FIX01 report](docs/V030_WS05_FIX01_ja.md). Runtime remains 0.2.2; G02 remains HOLD pending required matrix results.

## v0.3.0 development — WS-05 (Integration & Compatibility)

New end-to-end HTTPS/HTTP and exported-fixture OpenSSL/mTLS integration suite, cross-process replay and crash isolation, and actual prior-source upgrade checks. Local Linux results: 263 tests, 261 passed, two Windows Junction skips. G02 remains HOLD until the required Windows/Ubuntu × Python 3.11/3.13 CI evidence is reviewed. Runtime remains 0.2.2; no formal release. See [WS-05 report and verification instructions](docs/V030_WS05_ja.md). Native TLS accepted the keyAgreement-only wrong-KU fixture in this environment; explicit digitalSignature policy is required to reject it.

## v0.3.0 development — WS-04 (API / CLI / Auth)

All 24 fault types are accessible through 12 authenticated REST operations and 11 local CLI commands. Opt in with `X509LAB_ENABLE_FAULTS=1`. Scoped tokens may explicitly add `fault_access`; existing permissions are unchanged. Side-specific ZIP, independent private-key permission, audited export and fault readiness are available. See [WS-04 Japanese usage and acceptance report](docs/V030_WS04_ja.md). Runtime stays 0.2.2 until WS-06; integration and independent release gates are outstanding.

## v0.3.0 development — WS-03 (Advanced Fault Profiles)

All 24 catalog fault types are implemented at the internal engine level. Six new advanced types cover expired Root trust, signature-only mutation, non-CA issuer, path length violation, unknown critical extension, and mixed certificate/key generations. Normal API and both repository schemas remain unchanged; WS-02 Runs remain inspectable and exportable through the internal key-assembly interface. Public fault REST/CLI, ZIP/export audit adapters, integration and final release remain WS-04–06. See [WS-03 implementation and tests](docs/V030_WS03_ja.md).

## v0.3.0 development — WS-02 (Core Fault Engine)

Implements 18 of the 24 catalog fault types, with pinned read-only baseline snapshots, real X.509 transformations, independent semantic inspection, immutable Run publication and replay. The other six fault types remain planned for WS-03. Fault HTTP/CLI, public ZIP/key-export adapters and final release version are deferred. See [WS-02 implementation and tests](docs/V030_WS02_ja.md).

## v0.3.0 development — WS-01 (Isolation & Scenario Storage)

Independent fault catalog, strict scenario models, immutable pinned references, separate schema-1 SQLite storage, internal inspected-fixture publication, idempotency and access-scope checks. Normal schema 2 and REST/CLI contracts remain unchanged. Fault generation and external fault API/CLI are not connected yet. See [WS-01 implementation and tests](docs/V030_WS01_ja.md).

## v0.3.0 development — WS-00 (Normal Profile Finalization)

QA-01: reject a present but empty CSR SAN extension; an omitted SAN remains supported. This is an intermediate source milestone, not the final v0.3.0 release. Runtime/API version remains 0.2.2 until WS-06. Fault Injection is not implemented here. See [WS-00 implementation and quality gate](docs/V030_WS00_ja.md).

## v0.2.2 — Normal Profile Validation

Normal URI/DNS/IP SAN checks are shared across generated and external CSR issuance, renewal, verification and issuance/renewal replay. Reject malformed percent encoding, invalid authority hosts, excess DNS trailing dots and scoped IPv6 input. Existing certificate artifacts and SQLite schema remain unchanged; invalid historic SANs are preserved for inspection but fail normal verification. See [normal profile and upgrade notes (Japanese)](docs/V022_NORMAL_PROFILE_ja.md), [test report](docs/V022_TEST_REPORT_ja.md), and [API contract](docs/V2_API.md).

## v0.2.1 — Reliability & Validation Hardening (previous release)

Maintenance release of Multi-CA & Certificate Issuance API. Includes the AS-01–AS-10 fixes from the v0.2.0 assessment. See [hardening and upgrade notes (Japanese)](docs/V021_HARDENING_ja.md) and [v0.2.1 test report](docs/V021_TEST_REPORT_ja.md). API base and SQLite schema are unchanged; `/health` is liveness and `/ready` checks repository integrity.

- One lab root with multiple independent issuing CAs, and per-lab direct mode.
- Issue DUT and peer certificate sets through authenticated REST API or the new CLI.
- External PEM/DER CSRs, client/server/dual roles, URI/DNS/IP SANs, second-resolution validity.
- SQLite metadata, immutable generations, public or authorized private ZIP export, lab-local revocation.
- **[v0.2 quick start (Japanese)](docs/V2_QUICKSTART_ja.md)** · [API contract](docs/V2_API.md) · [Design](docs/V2_DESIGN.md) · [v0.2.0 test report (historical)](docs/V2_TEST_REPORT.md).

Install with `python -m pip install -r requirements.txt`; run all tests with `python run_tests.py`. Start `python run_server.py` after configuring local test secrets and API token. Use `/docs` or `/openapi.json`. The old `run_x509lab.py` workflow remains available; new CLI is `run_x509lab_v2.py`.

> TEST ONLY: never install this CA into system-wide trust or expose the service to the internet.

**A Python toolkit for local, disposable X.509 certificate issuance and provisioning tests.**

Create an encrypted private root CA, generate per-subject P-256 keys and signed CSRs, issue X.509 v3 leaf certificates, install public credentials, validate them, and simulate revocation. Intended for development, integration tests, workshops, and certificate lifecycle experiments.

> **TEST ONLY.** This is not a production CA, a general RFC 5280 validation engine, or a substitute for a trusted certificate service. Do not use its root certificates or private keys for production or publicly exposed systems.

## Legacy v0.1 workflow (still supported)

The sections below describe the legacy direct-CA CLI and profile (reserved v2 storage names and reparse points are now rejected).

## Features

- Encrypted PKCS#8 P-256 private keys; ECDSA/SHA-256 signatures
- Local root CA (`BasicConstraints: CA=true`, path length 0)
- Signed CSRs and CA-issued X.509 v3 leaf certificates
- Test URI `subjectAltName` tied to a local subject/identity ID
- Test leaf extended key usages: `clientAuth` **and** `serverAuth`
- Basic certificate validity, issuer signature, extension and key-possession checks
- Local fingerprint denylist to **simulate** revocation (not CRL or OCSP)
- Non-overwriting file creation, fail-closed validation and structured JSON CLI results
- Outputs written only under the extracted source directory's `artifacts/`
- Python regression tests and a source-only ZIP packaging script

## Requirements

- Python **3.11 or newer** (tested locally on Python 3.13)
- `cryptography==46.0.4`
- Windows PowerShell or a POSIX shell

## Quick start — Windows PowerShell

Extract the source ZIP, open PowerShell in the extracted `x509-provisioning-lab` directory, then run:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe run_tests.py

# Create a disposable local CA and three sample certificates.
.\.venv\Scripts\python.exe run_x509lab.py demo --root public-demo

# Enter the same SUBJECT passphrase used by the demo.
.\.venv\Scripts\python.exe run_x509lab.py verify-demo --root public-demo

# Inspect the generated files.
explorer.exe .\artifacts\public-demo
```

The `demo` command asks for two passphrases: one for the **CA** private key and one shared among the **sample subjects**. These are separate secrets. When generating new keys, both prompts require confirmation. Individual issuance lets each subject have its own passphrase.

## Quick start — Linux/macOS

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python run_tests.py
.venv/bin/python run_x509lab.py demo --root public-demo
.venv/bin/python run_x509lab.py verify-demo --root public-demo
```

## Manual issuance for an arbitrary subject

Replace `<python>` with `.\.venv\Scripts\python.exe` (Windows) or `.venv/bin/python` (POSIX).

```text
<python> run_x509lab.py init-ca --root demo-ca
<python> run_x509lab.py new-identity --root demo-ca --subject-id application-a
<python> run_x509lab.py issue --root demo-ca --subject-id application-a
<python> run_x509lab.py provision --root demo-ca --subject-id application-a
<python> run_x509lab.py check-key --root demo-ca --subject-id application-a
<python> run_x509lab.py verify --root demo-ca --subject-id application-a
```

CA passphrase is needed for `init-ca` and `issue`; subject passphrase is needed for `new-identity`, `provision`, `check-key`, and `verify`. All private keys stay encrypted on disk.

`--subject-id` names the logical owner of an identity; optionally supply `--identity-id` when you need more than one distinct certificate identity under that owner. This is a local file-management model, **not** a statement of requirements for any external certificate profile.

## Revocation simulation

```text
<python> run_x509lab.py revoke --root demo-ca --subject-id application-a --reason key-compromise
<python> run_x509lab.py verify --root demo-ca --subject-id application-a
```

The second command fails with exit status `2` and `CERT_REVOKED_LAB`. This is an expected secure rejection, not an error in the test itself. No CRL or OCSP response is generated.

## File layout

```text
x509-provisioning-lab/
├── run_x509lab.py
├── run_tests.py
├── src/x509_provisioning_lab/
├── tests/
├── scripts/
├── docs/
├── .github/workflows/
└── artifacts/
    ├── README.md                 # safe to publish
    └── public-demo/              # GENERATED; never publish
        ├── ca/private/root.key.pem
        ├── ca/public/root.cert.pem
        ├── ca/profile.json
        ├── ca/revocations.json   # appears after revocation
        ├── issued/
        └── subjects/<subject-id>/identities/<identity-id>/
            ├── private/identity.key.pem
            ├── request.csr.pem
            └── provisioned/
                ├── identity.cert.pem
                ├── lab-root.cert.pem
                └── receipt.json
```

Private keys are encrypted but **remain sensitive**. Do not commit or upload the generated `artifacts/` tree. The `.gitignore` excludes it. Use `python scripts/package_source.py` for a source-only release (not your file manager's ordinary ZIP action).

## Verification / limitations

- `python run_tests.py` runs the regression suite.
- Signing and validating use the real `cryptography` library, not a simulated cryptographic success response.
- The built-in verifier intentionally supports a narrow **single self-signed P-256 root → P-256 leaf** chain only. It does not implement arbitrary certificate-path building or all RFC 5280 policy requirements.
- The issued leaf has a **URI SAN**, not a DNS hostname SAN or IP SAN. It is not suitable for ordinary browser hostname validation without changing the profile.
- The local denial index is not a network revocation protocol; no hardware key storage, multi-user privilege separation, audit service, or secure factory boundary is provided.
- Test secrets may be supplied non-interactively through `X509LAB_CA_PASSPHRASE` and `X509LAB_SUBJECT_PASSPHRASE`, but environment variables can be exposed to local processes and debugging tools. Prefer interactive prompts and use CI variables only for disposable test material.
- The direct source launcher and editable installation are supported. A non-editable wheel install is **not** the recommended execution model because runtime output is deliberately anchored to the extracted source tree.

See [Security considerations](SECURITY.md), [design](docs/ARCHITECTURE.md), and [command reference](docs/COMMAND_REFERENCE.md).

## Release, contributions, license

See [RELEASE_NOTES.md](RELEASE_NOTES.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [MIT LICENSE](LICENSE). This code is supplied as a public-development candidate; review the license attribution and security assumptions before making it public.
