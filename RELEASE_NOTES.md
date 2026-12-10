# Release notes

## v0.4.1 — Release Quality & Initialization Concurrency Fix

- Address PR #3's two Medium review findings: aggregate per-test outcomes monotonically (ERROR > FAIL > other outcomes); skipped subtests cannot erase failure/error. CI process exit status and the exact allowed skip set still gate release.
- Serialize Lifecycle initialization, migration and startup verification using a persistent, empty, reserved sibling lock file and OS locking (POSIX flock / Windows byte-range lock). Wait at most 60 seconds for contention. Reject incomplete DBs and unsafe lock files; no stale PID/file deletion and no automatic recreation of partial repositories.
- Preserve all 535 v0.4.0 test IDs and add 20 (555 cumulative). Require 11 actual link checks and compatibility with four pinned historical sources, including v0.4.0. Preserve Normal/Fault/Lifecycle schemas 2/1/5, APIs and all RC2 safety controls. Upgrade offline; mixed-version concurrent initialization is not supported.
- Keep the existing v0.4.0 tag unchanged. v0.4.1 requires its own CI, independent review and release approvals. Canonical source `x509-provisioning-lab_v0.4.1_SOURCE.zip`, receipt `WS07_V041_FIX` / `EXTERNAL_APPROVAL_REQUIRED` / `TEST_ONLY`. See [patch release guide](docs/V041_RELEASE_ja.md).

## v0.4.0 — Certificate Lifecycle Lab (final release format)

- Retain RC2 certificate issuance, validity, simulated application, rollback, scenario safety and Fault Store behavior; Normal/Fault/Lifecycle schemas 2/1/5 are unchanged. Runtime version `0.4.0`.
- Incorporate RC2 assessment: clarify stored device health vs fresh target effective health, the non-atomic Normal/Lifecycle observation boundary (including the final step), and the required isolated-lab / external-writer operating conditions.
- Preserve 532 RC2 test IDs, add 3 final release gate tests (535 cumulative); require actual pinned v0.3.0, WS-05 and RC2 compatibility, individual test outcomes, exact platform skips, 10 real link checks and commit-bound four-environment archive comparison.
- Canonical source `x509-provisioning-lab_v0.4.0_SOURCE.zip`; receipt `WS07_FINAL` / `EXTERNAL_APPROVAL_REQUIRED` / `TEST_ONLY`. Final-build validation and external release approvals remain separate. See [final release and approval procedure](docs/V040_FINAL_RELEASE_ja.md).
- Native Lifecycle TLS (P1), multi-DUT management (P2), real-device integration and production CA use remain outside this release.

## v0.4.0rc2 — Lifecycle Safety & Scenario Integrity Hardening

- IA-R01: evaluate all lab-local recorded key/CA compromises by SPKI in validated snapshots; reject impacted registration, acknowledgment, selection and ordinary renewal; retain historical Normal data and administrator fresh-key recovery.
- IA-R02: require trusted pinned evaluation clock inside the simulated device write transaction, including apply and rollback delivery.
- IA-R03: verify per-action Normal and Lifecycle changes, operation/clock receipts and committed-event attribution; stop ambiguous or external drift as UNKNOWN. Normal and Lifecycle remain separate transaction boundaries.
- Fix the Fault Store sidecar validation race found in the first RC2 regression run; retain required file and link checks.
- Preserve the original 506 test IDs and add 26 tests (532 total); same DB schemas and release gates. Runtime `0.4.0rc2`, candidate only. See [RC2 assessment and release guide](docs/V040_WS07_RC2_ja.md).

## v0.4.0rc1 — Certificate Lifecycle Lab (WS-07 candidate)

- Retain WS-06 FIX01 runtime functionality and Normal/Fault/Lifecycle schemas 2/1/5; update version and readiness stage only.
- Refresh bilingual READMEs, security guidance and release procedures.
- Require all 506 pinned test IDs, per-test outcomes, exact platform skip IDs, acceptance mapping, historical compatibility and actual four-platform canonical ZIP comparison. Bind each CI job to the checkout SHA and checksum the exported source-commit file.
- Candidate package: `x509-provisioning-lab_v0.4.0_RC1_SOURCE.zip`; `RELEASE_CANDIDATE`. Independent approval and final publication remain external. Native lifecycle TLS (P1) and multi-DUT (P2) are deferred. See [RC1 assessment and publication guide](docs/V040_WS07_RC1_ja.md).

## v0.4.0.dev6 — WS-06 FIX01 SQLite Journal Concurrency Hardening (development)

- Inspect each SQLite sidecar with one non-following leaf stat; tolerate only optional sidecar disappearance, while retaining parent/link/reparse/hardlink/regular-file checks and strict main DB checks.
- Add seven deterministic regression cases (501 cumulative), including real SQLite journal disappearance during a scenario renewal. Parallel scenario tests now assert the step outcome and emit bounded public diagnostic codes.
- Require original 494 IDs and seven FIX01 IDs, real sidecar link checks, actual historical compatibility and exact archives across all four environments. Runtime version and Normal/Fault/Lifecycle DB schemas unchanged. See [FIX01](docs/V040_WS06_FIX01_ja.md).

## v0.4.0.dev6 — WS-06 Integration & Compatibility (development)

- Add 12 real localhost HTTP(S) integration cases and 3 evidence-gate tests (494 cumulative); validate 285 original and 479 prior test IDs, exact progress, strict skips and real links.
- Run actual pinned v0.3.0 and WS-05 sources in separate processes; verify 24 historical fault runs, 48 public bundles, 48 audited private exports and interrupted scenario continuation with preserved receipts. Require actual compatibility evidence in each CI job.
- Runtime version/readiness stage updated; Normal/Fault/Lifecycle schemas unchanged (2/1/5). No new production operation behavior. Native Lifecycle-driven TLS remains P1 deferred. [WS-06 verification](docs/V040_WS06_ja.md).

## v0.4.0.dev5 — WS-05 Scenario Lab & API (development)

- Opt-in authenticated Lifecycle REST API and trusted local CLI using the same typed operation facade and durable idempotency journal. Read-only status, clocks, policies, explicit registration and selected issuer, issuance, simulated activation, reconciliation, rollback and operation events.
- Immutable bounded scenarios, explicitly advanced runs, expected-versus-actual evidence, PASS/FAIL/UNKNOWN/NOT_RUN distinctions; no automatic redispatch after interruption. Simulated DUT evidence is not real hardware attestation.
- Checked additive Lifecycle schema 1/2/3/4 to 5 migration; Normal 2 and Fault 1 unchanged. No arbitrary scripts, network destinations or credentials in recipes. Direct external CSR needs a trusted embedded signer for proof after issuance.
- 32 added tests (479 cumulative); development build only. Four-environment CI and independent assessment remain required. [WS-05 guide](docs/V040_WS05_ja.md).

## v0.4.0.dev4 — WS-04 FIX01 (CI timeout & diagnostics)

- Windows test subprocess budget increased from 600 to 1200 seconds; Linux remains 600 seconds. Matrix job timeout is 30 minutes.
- Preserve strict skip/link/manifest/archive gates; never pass a timed-out or incomplete suite.
- Record per-test START/FINISH and elapsed duration in `test-progress.txt`, including last active test and ten slowest completed tests in `integration-ci.json`.
- 6 added diagnostics regression tests (447 cumulative). Runtime, database schemas and lifecycle contracts unchanged.
- Development build only; Windows confirmation and four-environment reproducibility remain required.


## v0.4.0.dev4 — WS-04 Failure & Rollback Engine (development)

- Add simulated Leaf application and explicit old/new/unknown reconciliation with durable fencing and fresh P-256 challenge proof; do not infer application from issuance.
- Add guarded historical Leaf/issuer rollback, opt-in automatic rollback on positively observed failure, staged candidate discard, and explicit administrator fresh-key recovery renewal / offline no-receipt issuance abandonment.
- Checked Lifecycle schema 1/2/3 to 4 migration; Normal schema 2, Fault schema 1, Normal API, and Fault Generator unchanged. Test-only in-process operations; readiness only over HTTP/CLI.
- 40 new tests (441 cumulative), including actual process exit around apply/rollback boundaries. Four-environment CI and external review still required. See [WS-04](docs/V040_WS04_ja.md).

## v0.4.0.dev3 — WS-03 Certificate Renewal Engine (development)

- Add trusted, scoped Leaf/intermediate renewal with fixed predecessor, active key source, pinned issuer object, durable operation ID and Normal idempotency receipt. Stage without device application; explicit local issuer selection can complete CA renewal.
- Persist dispatch and bounded retry state, reject known compromised SPKI chains, reconcile committed receipts after interruption without automatic ambiguous redispatch.
- Checked Lifecycle schema 1/2 to 3 migration; Normal schema 2, Fault schema 1, normal public API contracts and generator unchanged.
- 39 new tests (401 cumulative), including actual child-process termination before signing and after Normal commit. Four-environment CI and external review still required. See [WS-03](docs/V040_WS03_ja.md).

## v0.4.0.dev2 — WS-02 Validity & Generation Management (development)

- Add read-only X.509 validity snapshots, per-target thresholds, bounded isolated evaluation clocks, explicit simulated initial registration, candidate and active issuer selection, drift detection and acknowledgment.
- Transactionally migrate the exact healthy Lifecycle schema 1 to 2 without rewriting existing journal rows. Normal schema 2 and Fault schema 1 unchanged.
- All new mutations are trusted in-process only and scoped; no device writes, issuance/renewal orchestration, proof of possession or rollback. CI requires 362 tests and WS-02 evidence. See [WS-02](docs/V040_WS02_ja.md).

## v0.4.0.dev1 — WS-01 FIX01 (development)

- Fix Windows test fixture SQLite connection lifetime; transaction context alone does not close the database handle.
- Add deterministic connection-closure assertions and a retained-reference regression test for normal access and schema rejection (321 cumulative tests).
- Keep all runtime code and database schemas unchanged. Require FIX01 evidence in the existing four-environment gate.

## v0.4.0.dev1 — WS-01 Lifecycle Foundation (development)

- Independent lifecycle metadata database (schema 1), explicit opt-in, strict scoped authorization, transactional intent and append-only journal.
- Readiness API/CLI only; no issuance, installation, or rollback execution. Normal/Fault contracts and schemas retained.
- Development-only archive and four-environment gate; not publication approval. See [WS-01](docs/V040_WS01_ja.md).

## v0.3.0 — Certificate Fault Injection Lab

Final-format release build; publication is gated by the final commit CI and independent approval (see the [release procedure](docs/V030_FINAL_RELEASE_ja.md)).

- Includes normal Multi-CA issuance, external CSR, renewal, immutable generations, verification and lab-local revocation; all 24 fault profiles, 12 REST operations, 11 CLI commands, scoped opt-in and audited side-specific exports.
- Retains the RC2 full-byte canonical archive verification and the runtime/API version 0.3.0, generator ID, normal schema 2 and fault schema 1. No runtime code or DB schema changes from RC2.
- Release-format ZIP/receipt omit the candidate suffix; final CI rejects candidate evidence, checks actual canonical archives and receipts from each matrix job, and saves the verified source package. A build receipt requires external release approval.
- Rewrite English/Japanese README around current capabilities; retain historical reports and move the legacy CLI quick starts into `docs/`. Automated device credential application/rollback and RTC/network fault scenarios are future work.

## v0.3.0 RC2 — Canonical Archive Verification Hardening (2026-12-06)

- Address the post-merge PR #1 review: reject non-member bytes and noncanonical local/central metadata using exact byte comparison against canonical reserialization.
- Verify and hash a single immutable input snapshot. Preserve legacy noncanonical verification and the canonical-stored-v1 format.
- Share the deterministic serializer between packaging and verification; retain runtime version 0.3.0 and database schemas.
- Add seven regression tests (283 cumulative) and revision-specific CI gates; RC2 is a release candidate pending new CI and final approval. [RC2 guide](docs/V030_WS06_RC2_ja.md).

## v0.3.0 RC1 — WS-06 (2026-12-06)

- Runtime version 0.3.0; retain generator version 0.3.0-ws03 for historical Run compatibility.
- All 24 opt-in certificate fault profiles; 12 API operations and 11 local CLI commands; separate databases and audited private export.
- Canonical source ZIP format `canonical-stored-v1`: exact committed bytes, POSIX UTF-8 ordering, fixed metadata, stored entries and four-job digest comparison.
- WS-05 FIX02 G02 passed; RC1 is not a final approved release. [WS-06 guide](docs/V030_WS06_ja.md).


## v0.3.0 development milestone — WS-05 FIX02

- Fix H12 native Windows `mklink /J` output decoding under Python UTF-8 mode; share a binary subprocess helper across Junction tests.
- Preserve real guard verification, require exact rejection codes in H12, and fail on Junction creation errors or timeouts.
- Add three portable native-output regression tests (271 cumulative); maintain strict Windows Junction and real-symlink matrix policies.
- Product source, runtime 0.2.2 and repository schemas unchanged; G02 HOLD pending CI evidence.

## v0.3.0 development milestone — WS-05 FIX01

- Classify TLS peer certificate rejection separately from transport resets. Require the expected certificate verification code and independent OpenSSL oracle.
- Isolate test-run bytecode caches and compare CLI/API/OpenAPI versions against source project metadata.
- Exercise real Windows Junction fallback when file symlink privilege is unavailable in local tests; formal matrix requires actual symlinks. Keep hardlink verification independent.
- No change to runtime PKI, API, schemas or version. G02 remains HOLD.

## v0.3.0 development milestone — WS-05

- Added 9 transport-to-fixture integration tests, real HTTPS/HTTP, OpenSSL, TLS 1.3 mTLS, two-process replay, crash isolation and actual WS-04 upgrade audit preservation.
- Strengthened CI skip gate and evidence upload. Local Linux suite: 261 passed / 263; 2 Windows-only skips; G02 HOLD pending platform CI.
- No changes to product source, existing test files, DB schemas or runtime version. See [WS-05 report](docs/V030_WS05_ja.md).

## v0.3.0 development milestone — WS-04 (2026-12-06)

- Connect all 24 fault profiles through 12 authenticated REST operations and 11 trusted local CLI commands. Explicit opt-in; scoped fault_access defaults false.
- Side-specific public/authorized private ZIP exports, isolated readiness, body limit, strict JSON, independent permissions and per-export audit. Retain normal schema 2 and fault schema 1.
- 33 new acceptance tests; cumulative 254 tests, 252 PASS / 0 FAIL / 2 Windows-only SKIP on Linux. Actual WS-03 Runs: 24 replays/inspections, 48 public and 48 authorized private exports.
- See [WS-04 report](docs/V030_WS04_ja.md). This is an intermediate milestone; runtime remains 0.2.2.

## v0.3.0 development milestone — WS-03 (2026-12-06)

- Complete all 24 catalog fault types. Six advanced profiles: expired_root, invalid_signature, issuer_not_ca, pathlen_exceeded, unknown_critical_extension, mixed_generation (key/intermediate).
- Expired-root trust override only on the verifier side. Signature fault changes exactly one bit in ECDSA r and preserves the original TBS. Pathlen fault retains the original constrained intermediate and adds one ephemeral subCA. No arbitrary signing parameters or CA key persistence.
- Independently inspect actual certificate bytes, ordered presentation, constraints, pinned replacement generations and exact trust override. Require explicit authorized private-key assembly; no public export endpoint yet.
- Preserve schema 2 normal and schema 1 fault repositories; actual WS-02 18 historical Runs and 36 key plans rechecked, no stored changes. Runtime/API version remains 0.2.2 until WS-06.
- 24 new tests; cumulative 221 tests, 219 PASS / 0 FAIL / 2 Windows-only SKIP in Linux with actual v0.2.1 source. G01 engine coverage complete; public API/CLI and integration release gates remain outstanding.
- See [WS-03 report](docs/V030_WS03_ja.md).

## v0.3.0 development milestone — WS-02 (2026-12-06)

- Read-only, fixed-generation baseline capture and core fault engine (18 catalog types).
- Inspect actual certificate signatures, semantic changes, presentation artifacts, trust anchors and key plans before committing a Run.
- Preserve normal repositories and the opposite endpoint; support direct mode, PEM/DER, controlled validity windows, Run-local revocation overlays, and bounded generation concurrency.
- Re-inspection and authorized internal encrypted key assembly; no public fault router/CLI/ZIP or key-export audit adapter yet. Six advanced profiles remain WS-03.
- 30 new tests; cumulative 197 tests, 195 PASS / 0 FAIL / 2 Windows-only SKIP in Linux. Runtime/API version stays 0.2.2.
- See [WS-02 report](docs/V030_WS02_ja.md).

## v0.3.0 development milestone — WS-00 (2026-12-06)

- QA-01: reject explicitly empty CSR SAN extensions on the shared validation path.
- Integrate Q01–Q13 without relaxing acceptance conditions; Q13 supports actual v0.2.1 fixtures and an isolated fallback for routine CI.
- No DB/API schema change or Fault Injection. Intermediate source milestone; runtime version remains 0.2.2 until WS-06.
- See [WS-00 quality gate](docs/V030_WS00_ja.md).

## v0.2.2 — Normal Profile Validation (2026-12-06)

- RA-01: shared URI component grammar, strict percent encoding, authority host and scheme-specific-part checks across normal issuance, CSR, renewal, verify and issuance/renewal replay.
- RA-02: deterministic DNS normalization (one trailing dot), strict IP input and `INVALID_SAN` errors, duplicate checks after normalization.
- RA-03: corrected startup/readiness integrity documentation.
- Preserve historic artifacts and DB schema 2. Normal verify and issuance/renewal replay reject historic malformed SANs; export remains available for inspection.
- Include previous 16 independent reassessment tests and 12 additional SAN boundary/entry-path tests; include real v0.2.1 upgrade checker.
- No Fault Injection feature in this maintenance release.

## v0.2.1 — Reliability & Validation Hardening (2026-12-06)

- AS-01: validate stored object and pinned CA artifacts before idempotent replay.
- AS-02: preserve signed external CSR Subject values during renewal, retaining public-request normalization.
- AS-03/05/06/07: strict booleans, ISO timestamp/UTC range validation, common 32–4096 token bounds.
- AS-04/10: reserve v2 namespaces in legacy CLI; reject Windows reparse points using lstat, including Python 3.11.
- AS-08/09: add repository readiness endpoint, export-time revocation metadata (no implicit verification).
- Preserve API base, SQLite schema 2 and prior immutable certificate objects; no automatic migration or deletion.
- Add independent-assessment regression suite, new boundary tests, and upgrade check. Windows-only junction test is pending on real Windows.


## v0.2.0 — Multi-CA & Certificate Issuance API (2026-12-05)

- Added isolated v2 PKI/service/API, SQLite, direct/intermediate lab modes, multiple issuing CAs, issuance and renewal of DUT/peer certificate sets, external CSR, PEM/DER ZIP, role/SAN/validity options.
- Added scoped bearer authentication, explicit Leaf-only key export, immutable generations, idempotency, and lab-local revocation.
- Preserved legacy core, CLI, and regression tests. Separate v2 CLI/server launchers and repository.
- Added actual TLS mutual authentication interoperability test, API/concurrency/storage/negative tests, and v2 usage documentation.
- Local Linux/Python 3.13 results are documented; Windows and GitHub CI require verification after upload. Not production CA, not a full peer simulator.

## v0.1.0 — public-source candidate (2026-11-07)

- Extracted and generalized X.509 certificate workflows into a standalone Python package.
- Implemented an independent local root CA, subject-side P-256 key generation, signed CSR, CA issuance, simulated public credential installation, verification and local revocation simulation.
- Added a generic example with three independently issued identities.
- Added source-only packaging, GitHub CI, documentation, and automated positive/negative tests.
- Preserved fail-closed error handling and encrypted local private-key storage.

**Compatibility:** This public CLI uses new command names, namespaces, file paths and output metadata. It is not a drop-in replacement for other private prototypes. Pre-existing local credential directories should not be copied or reused without a deliberate compatibility review.

## v0.5.0.dev1 — WS-01 Communication Foundation (development)
Independent Schema1 metadata store, opt-in and scoped read-only API/CLI, fixed normal credential references, audited internal encrypted Leaf use, durable intents and explicit recovery. Native TLS, Fault and Lifecycle adapters and worker effects remain downstream. Retains 555 prior test IDs and adds 30. See docs/V050_WS01_ja.md.

## v0.5.0.dev2 — WS-01-FIX01 (development)
Recovery capacity reservation for R2-CM-001. Normal admission preserves per-attempt KEY_USE and abandonment page budgets; protected recovery may release only its own reservation under the SQLite write lock. Schema 1 and all 585 prior test IDs retained; 8 added. Native TLS still unavailable. GitHub matrix and R2 re-review pending; not publication approval.

## v0.5.0.dev3 — WS-01-FIX01-CI01 (development)

Handle the last-link unlink race in optional SQLite sidecars for Fault, Lifecycle and Communication by bounded, non-following re-observation. Required files, hardlinks, reparse points and I/O errors remain fail-closed. Retain all 593 previous test IDs and require five new regression IDs. No schema, API or capacity-policy change. Full matrix CI, R2 re-review and owner approval are still required.

## v0.5.0.dev4 — WS-02A (development candidate)
Owner-approved WS-01 baseline; isolated internal loopback TLS/mTLS worker, TLS 1.2/1.3, fixed echo/HTTPS, audited durable result. Existing 598 IDs retained; 12 added. WS-02 not closed. See docs/V050_WS02A_ja.md.

## v0.5.0.dev5 — WS-02B Native TLS Safety (development)
Classify confirmed certificate/policy rejection separately from inconclusive worker errors and generic I/O failures. Add durable, bounded worker slots with independent supervisor/worker leases and nonce binding, framed parent-liveness pipe, bounded output capture, restart cleanup and up to four concurrent Labs. Retain 610 prior IDs and add 13. WS-02 remains open pending detailed design reconciliation, matrix CI, R2 review and owner approval. See docs/V050_WS02B_ja.md.

## v0.5.0.dev6 — WS-02C Formal Native TLS acceptance candidate
Implements the WS-00 v1.1.0 CT-11..17 scope: dual-ended fresh nonce probe, observed Leaf fingerprints, fixed HTTPS GET `/probe` and header/body limits, mutual authorization rendezvous before application data, explicit single-peer internal start/status/stop with local-only observations, role/port/lease and deadline limits. Retains 623 prior mandatory tests and adds 16; all four CI environments and owner approval remain required. See docs/V050_WS02C_ja.md.

## v0.5.0.dev7 — WS-02C-FIX01 (development)
Durable, atomic single-peer stop intent/key reservation before any worker notification; bound result completion, recovery capacity, preservation of unresolved requests and old receipts. Reject buffered surplus probe data before reply and positively identified excess data at TLS shutdown. Retain 639 required tests and add 11. See docs/V050_WS02C_FIX01_ja.md.
