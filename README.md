# X.509 Provisioning Lab

> **Development build 0.5.0.dev3 / WS-01-FIX01-CI01 Recovery Capacity & SQLite Sidecar Race Fix**. No native TLS communication implemented yet. The v0.4.1 sections below describe retained functionality and history. See [CI01 guide](docs/V050_WS01_FIX01_CI01_ja.md), [FIX01 guide](docs/V050_WS01_FIX01_ja.md), [WS-01 guide](docs/V050_WS01_ja.md) and [approved WS-00 record](docs/V050_WS00_APPROVAL.json). ChatGPT technical review and owner approval remain required.

[日本語](README_ja.md) · [Release notes](RELEASE_NOTES.md) · [Security](SECURITY.md) · [Releases](https://github.com/Dorebom/x509-provisioning-lab/releases)

**Version 0.5.0.dev3 — WS-01-FIX01-CI01 Recovery Capacity & SQLite Sidecar Race Fix.** A Python toolkit for local, disposable X.509 issuance, provisioning and negative certificate tests. Create a test root, independent issuing CAs, DUT and peer credentials, and controlled invalid certificate fixtures. Use authenticated REST APIs, Swagger UI or local CLI commands.

> **TEST ONLY.** Not a production CA, a general RFC 5280 path validator, or a real-device lifecycle orchestrator. Never install lab roots in system-wide trust, use real credentials, or expose this service to the internet. Fault and Lifecycle operations are disabled by default.

> **Final release format, external approval required.** Version 0.4.1 retains the v0.4.0 lifecycle safety fixes and corrects mixed subtest outcome evidence and concurrent Lifecycle initialization. The package receipt and CI are build evidence, not publication approval. See the [v0.4.1 release guide](docs/V041_RELEASE_ja.md) and [Lifecycle usage](docs/V040_WS05_ja.md).

## Upgrading from v0.4.0

Stop **all** old processes, back up the complete repository offline, then start only v0.4.1 processes on a local filesystem. No database schema migration is required. Lifecycle opt-in creates the reserved empty file `artifacts/lifecycle-repository.init.lock`; keep it in place, never remove or replace it while any process may be using it. All cooperating processes use OS locking during initialization, migration and startup checks. Wait for at most 60 seconds for the initialization lock; if initialization remains unavailable, inspect and restart rather than recreating the database. A repository directory that already exists without a valid DB is not recreated. Mixed-version concurrent startup and network filesystems are not supported. Normal/Fault initialization behavior is not changed.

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

Use a fresh source checkout or the project-generated `x509-provisioning-lab_v0.5.0_WS01_FIX01_CI01_SOURCE.zip` from an approved release (or its separately identified, validated pre-publication build). GitHub's automatic source archives are not the canonical package. Python 3.11+ is required; CI targets Python 3.11 and 3.13 on Ubuntu and Windows. Git and OpenSSL CLI 3+ are required for the full strict release suite. For macOS, POSIX commands may work but it is not in the release matrix.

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

The runtime version is `0.4.1`. Source execution is the recommended model; see the [legacy quick start](docs/LEGACY_QUICKSTART.md) for the direct-CA CLI.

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

### Interpreting status and scenario reports (required operating boundary)

- `GET /api/v1/lifecycle/labs/{lab}/targets/{kind}/{logical}/device` returns persisted observation `health`, not a live safety verdict. A simulated device may still show `CONFIRMED` after a shared key was compromised. Obtain fresh target status (`GET .../targets/{kind}/{logical}` or CLI `lifecycle status`) and use `effective_health` for the current evaluated safety. Neither is a real hardware attestation or a guarantee beyond the observation instant.
- Use a dedicated disposable lab. Before starting and throughout a scenario run, stop all other writers to that lab (other API/CLI callers, issuance, revocation, selection and clock changes); this is an operational prerequisite, not an enforced distributed lock. The final Normal snapshot and Lifecycle report commit are separate transactions. A concurrent Normal commit after the last observation can leave historical `PASS` even in the final step. Subsequent operations detect drift; do not treat historical PASS or an idempotent replay as current safety. Re-read status, stop on drift, and explicitly reconcile before starting a new run.
- `PASS` means the expected result at the observed boundary, including an intentionally expected failure; it does not mean successful certificate application. A real DUT, lifecycle-driven native TLS, production trust and atomic multi-database orchestration are not provided.

## Verify or build a source package

Download the canonical source ZIP and its receipt from the approved release, then compare SHA-256 with the published, trusted release value before extracting. From a trusted checkout:

```sh
python scripts/verify_archive.py PATH_TO_ZIP --canonical
python scripts/package_source.py --out-dir ../release-output
```

The strict verifier reconstructs the canonical ZIP from validated members and compares every byte. The receipt describes the build, not an independent approval. Publish only after final commit CI, independent assessment, owner approvals and tag CI. See the [v0.4.1 release guide](docs/V041_RELEASE_ja.md). v0.4.0 evidence is not v0.4.1 build evidence. The deterministic ZIP excludes runtime credentials; do not use an ordinary archive of a working directory. SHA-256 / manifest verification does not authenticate the publisher by itself.

## Documentation

| Guide | Purpose |
|---|---|
| [Normal quick start (Japanese)](docs/V2_QUICKSTART_ja.md) | Create a lab, issue DUT/peer sets and use REST / CLI |
| [Normal API and CLI](docs/V2_API.md) / [Design](docs/V2_DESIGN.md) | Contracts, storage, authorization and compatibility |
| [Fault profiles and operation (Japanese)](docs/V030_WS04_ja.md) | 24 profiles, scenario/run/export workflow |
| [Integration report (Japanese)](docs/V030_WS05_ja.md) | Native TLS, old-version upgrade and test boundaries |
| [RC2 archive hardening (Japanese)](docs/V030_WS06_RC2_ja.md) | Historical review fix and tests |
| [v0.4.1 patch release procedure (Japanese)](docs/V041_RELEASE_ja.md) | Review fixes, startup lock and publication gates |
| [v0.4.0 final release procedure (Japanese)](docs/V040_FINAL_RELEASE_ja.md) | Final build, evidence, external review and publication gates |
| [Lifecycle API and scenario guide (Japanese)](docs/V040_WS05_ja.md) | Registration, renewal, rollback and run reports |
| [v0.3.0 final release procedure (historical)](docs/V030_FINAL_RELEASE_ja.md) | Earlier publication gates |
| [Legacy CLI](docs/LEGACY_QUICKSTART.md) | v0.1-compatible direct root/leaf flow |

Historical milestones are in [Release notes](RELEASE_NOTES.md) and `docs/`; the historical reports retain their original version and gate status. For upgrades, stop the service, back up the complete runtime data privately and preserve the database and matching artifacts together. Normal schema 2 and fault schema 1 are unchanged; Lifecycle migrates 1/2/3/4 to 5; downgrade compatibility is not guaranteed. See [normal upgrade guidance](docs/V022_NORMAL_PROFILE_ja.md).

[MIT License](LICENSE) · [Contributing](CONTRIBUTING.md) · [Security reporting](SECURITY.md)
