# X.509 Provisioning Lab

[日本語](README_ja.md) · [Release notes](RELEASE_NOTES.md) · [Security](SECURITY.md) · [Releases](https://github.com/Dorebom/x509-provisioning-lab/releases)

**Version 0.4.0rc2 — Certificate Lifecycle Lab / WS-07 RC2.** A Python toolkit for local, disposable X.509 issuance, provisioning and negative certificate tests. Create a test root, independent issuing CAs, DUT and peer credentials, and controlled invalid certificate fixtures. Use authenticated REST APIs, Swagger UI or local CLI commands.

> **TEST ONLY.** Not a production CA, a general RFC 5280 path validator, or a real-device lifecycle orchestrator. Never install lab roots in system-wide trust, use real credentials, or expose this service to the internet. Fault and Lifecycle operations are disabled by default.

> **Release candidate (not final publication).** RC2 addresses the three RC1 assessment findings: lab-wide compromised-key evaluation, atomic simulated clock/effect checking, and scenario transition integrity. It retains the commit-bound CI evidence, per-test outcomes and acceptance-map validation. New matrix CI and external independent approval are required. See [RC2 release guide](docs/V040_WS07_RC2_ja.md) and [Lifecycle usage](docs/V040_WS05_ja.md).

## What is available

| Capability | Description |
|---|---|
| Normal PKI | Shared root / multiple intermediate CAs, direct mode, P-256 keys, external PEM/DER CSRs, client/server/dual EKU, URI/DNS/IP SAN, second-resolution validity |
| Issuance and generations | Issue and renew DUT/peer certificates, reuse or rotate keys, pin historical generations, verify at an explicit time, simulate revocation |
| Fault injection | 24 controlled fault profiles; immutable scenario/run references; independent inspection; 12 REST operations and 11 CLI commands |
| Exports and access | Side-specific public bundles, separately authorized and audited leaf-key exports; scoped tokens; separate normal and fault storage |
| Lifecycle (simulated) | Independent validity, pinned renewal, fenced simulated application and rollback, local cryptographic proof, bounded scenario runs and reports |
| Release integrity | Deterministic source ZIP, complete SHA-256 manifest, exact canonical ZIP verification; Windows/Linux CI matrix |

```mermaid
flowchart LR
    U[REST / CLI] --> N[Normal PKI service]
    U --> F[Opt-in fault service]
    N --> DB[(Normal store / schema 2)]
    DB -->|Pinned read-only snapshots| F
    F --> I[Generator and inspector]
    I --> FD[(Fault store / schema 1)]
    FD --> B[DUT or peer fixture bundle]
    U --> L[Opt-in Lifecycle service]
    DB -->|Pinned generations| L
    L --> LD[(Lifecycle store / schema 5)]
    LD --> S[Simulated DUT / peer and run reports]
```

## Install and run

Use a fresh source checkout or the project-generated `x509-provisioning-lab_v0.4.0_RC2_SOURCE.zip` from a verified candidate build. GitHub's automatic source archives are not the canonical package. Python 3.11+ is required; CI targets Python 3.11 and 3.13 on Ubuntu and Windows. Git and OpenSSL CLI 3+ are required for the full strict release suite. For macOS, POSIX commands may work but it is not in the release matrix.

Windows PowerShell, from the repository root:

```powershell
py -3.13 -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -r requirements.txt
& $py run_x509lab_v2.py --version
& $py run_tests.py
```

Linux / POSIX shell:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python run_x509lab_v2.py --version
.venv/bin/python run_tests.py
```

The runtime version is `0.4.0rc2`. Source execution is the recommended model; see the [legacy quick start](docs/LEGACY_QUICKSTART.md) for the direct-CA CLI.

### Normal certificate API

Configure disposable passphrases and an API token using the [normal quick start](docs/V2_QUICKSTART_ja.md). Start `python run_server.py` with the configured virtual environment. The default bind is `127.0.0.1:8000`.

- `/docs` — Swagger UI (standard assets are fetched from a CDN).
- `/openapi.json` — OpenAPI contract, usable without the Swagger assets.
- `/api/v1/health` — liveness and version; `/api/v1/ready` — storage readiness.

Use the Bearer token for certificate operations. The [normal API contract](docs/V2_API.md) describes issuance, renewal, verification and export. Keep passphrases, tokens and generated artifacts outside version control.

### Fault injection (explicit opt-in)

Prepare valid DUT and peer certificate sets first. In the server's configured PowerShell session, set `$env:X509LAB_ENABLE_FAULTS = '1'` and run `& $py run_server.py` (POSIX: `X509LAB_ENABLE_FAULTS=1 .venv/bin/python run_server.py`). The fault catalog is available through authenticated `GET /api/v1/fault-catalog`. See [fault API / CLI guide](docs/V030_WS04_ja.md) for scenario creation, inspection, run and export examples. Only an authorized operator should enable this mode. Disable it again by restarting without the opt-in.

`FIXTURE_READY` / `INTENDED_FAULT_CONFIRMED` mean the fixture was generated and inspected, not that a real DUT passed an authentication test. Some TLS acceptance behavior depends on the verifier policy (including KU, trust anchor validity and lab-local revocation). Real-device renewal, application and rollback, native transport failure/RTC simulation, a general TLS peer simulator and a dedicated GUI are outside this build. Lifecycle uses explicit simulated steps.

### Certificate Lifecycle Lab (explicit opt-in)

Set `X509LAB_ENABLE_LIFECYCLE=1` in the server or local CLI environment. REST uses independently authorized bearer scopes (`lifecycle_access`); issuer mutations and recovery issuance require administrator authorization. All mutations require `Idempotency-Key`. Prefix: `/api/v1/lifecycle/labs/{lab}`. The local CLI uses `python run_x509lab_v2.py lifecycle --help` and JSON request files. Start with existing disposable certificates, explicitly register the issuer and simulated DUT, then create a recipe and advance the run one step at a time. The report differentiates expected failure, unexecuted steps, mismatches and interrupted outcomes. No scripts, arbitrary endpoints or credentials are allowed in recipes. External CSR is available through direct renewal; application of such a credential needs a trusted embedded signer (not supplied by the default launcher). See [Lifecycle API and scenario guide](docs/V040_WS05_ja.md).

## Verify or build a source package

Download the canonical source ZIP and its receipt from the approved release, then compare SHA-256 with the published, trusted release value before extracting. From a trusted checkout:

```sh
python scripts/verify_archive.py PATH_TO_ZIP --canonical
python scripts/package_source.py --out-dir ../release-output
```

The strict verifier reconstructs the canonical ZIP from validated members and compares every byte. The receipt describes the build, not an independent approval. Only publish after reviewing the final commit's four test jobs, reproducible-release job and independent assessment. See the [v0.4.0 RC2 release guide](docs/V040_WS07_RC2_ja.md). RC2 is not the final v0.4.0 package; final version and metadata require their own CI. The deterministic ZIP excludes runtime credentials; do not use an ordinary archive of a working directory. SHA-256 / manifest verification does not authenticate the publisher by itself.

## Documentation

| Guide | Purpose |
|---|---|
| [Normal quick start (Japanese)](docs/V2_QUICKSTART_ja.md) | Create a lab, issue DUT/peer sets and use REST / CLI |
| [Normal API and CLI](docs/V2_API.md) / [Design](docs/V2_DESIGN.md) | Contracts, storage, authorization and compatibility |
| [Fault profiles and operation (Japanese)](docs/V030_WS04_ja.md) | 24 profiles, scenario/run/export workflow |
| [Integration report (Japanese)](docs/V030_WS05_ja.md) | Native TLS, old-version upgrade and test boundaries |
| [RC2 archive hardening (Japanese)](docs/V030_WS06_RC2_ja.md) | Historical review fix and tests |
| [v0.4.0 RC2 release procedure (Japanese)](docs/V040_WS07_RC2_ja.md) | Candidate, evidence, external review and publication gates |
| [Lifecycle API and scenario guide (Japanese)](docs/V040_WS05_ja.md) | Registration, renewal, rollback and run reports |
| [v0.3.0 final release procedure (historical)](docs/V030_FINAL_RELEASE_ja.md) | Earlier publication gates |
| [Legacy CLI](docs/LEGACY_QUICKSTART.md) | v0.1-compatible direct root/leaf flow |

Historical milestones are in [Release notes](RELEASE_NOTES.md) and `docs/`; the historical reports retain their original version and gate status. For upgrades, stop the service, back up the complete runtime data privately and preserve the database and matching artifacts together. Normal schema 2 and fault schema 1 are unchanged; Lifecycle migrates 1/2/3/4 to 5; downgrade compatibility is not guaranteed. See [normal upgrade guidance](docs/V022_NORMAL_PROFILE_ja.md).

[MIT License](LICENSE) · [Contributing](CONTRIBUTING.md) · [Security reporting](SECURITY.md)
