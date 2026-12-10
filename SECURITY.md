# Security considerations

The lab-only Fault Injection API is exposed only after explicit opt-in. Ordinary scoped tokens cannot invoke it. Never grant fault or private-export permission to untrusted users; use a dedicated private network and test-only trust anchors. See [fault API security and operation](docs/V030_WS04_ja.md). Do not export CA private keys; Leaf-key ZIPs remain sensitive. Fault mode is not a production CA or an isolation boundary against hostile local OS users.

For v0.2 API and SQLite storage see [V2 design and security boundary](docs/V2_DESIGN.md). The original notes below describe the legacy v0.1 workflow. All modes remain TEST ONLY. See [v0.2.2 normal SAN policy](docs/V022_NORMAL_PROFILE_ja.md) for URI/DNS/IP syntax and historic-artifact handling. SAN checks are syntax/profile checks, not identity authorization or scheme-specific semantic checks. See [v0.2.1 hardening](docs/V021_HARDENING_ja.md) for stricter input handling, reserved namespaces, replay integrity and reparse-point handling.

This project creates **test credentials**. It is intentionally not a public trust service or production-grade CA.

## Supported uses

- Local cryptography and certificate-lifecycle development
- Reproducible integration-test fixtures and disposable certificate provisioning
- Negative tests for validity windows, trust mismatches, possession failures and local denial indexes

## Outside the security boundary

- Public trust, registration authority operations, HSM/TPM-backed key isolation
- Production-grade certificate policy and path validation, CRL/OCSP publication
- Key escrow, remote production enrollment, factory line separation, multi-operator approvals
- Production-grade distributed issuance coordination or crash-safe device credential rotation (the local test repositories do use SQLite transactions and integrity checks)
- Hardened security isolation against malicious users sharing the same host

The CA signing private key and subject private keys currently reside on the same host in different subdirectories. This reflects a **simulated** provisioning environment, not a real security boundary.

## Avoid publishing secrets

- `artifacts/` contains encrypted private keys and should never enter version control or a GitHub upload.
- The `.gitignore` excludes generated artifacts, but .gitignore alone does **not** protect against `git add -f`, manual ZIP creation or accidental file placement elsewhere.
- Use `python scripts/package_source.py`, which applies a source-file allowlist and scans for credential-like content. Verify a candidate with `python scripts/verify_archive.py PATH_TO_ZIP --canonical` (RC2 and later): canonical reserialization must match the complete input bytes, including local headers and archive boundaries. The legacy mode without `--canonical` is not a release gate. This is structural/content integrity, not publisher authentication or a guarantee that all possible secrets are absent; compare a trusted external SHA-256 or signature as well. Only process appropriately sized source archives from trusted origins. A generated final-format receipt is not independent release approval; use the approved commit and release evidence as described in the [RC2 release guide](docs/V040_WS07_RC2_ja.md).
- Treat passphrases and generated key files as sensitive even though they are intended for testing.
- Interactive hidden prompts are preferred. Environment-variable secrets are suitable only for isolated throwaway CI fixtures.

## Limits of validation

Validation checks a pinned, single-root test certificate chain, expected critical extensions, P-256 keys, ECDSA signatures, validity windows, local denylist and challenge-response key possession. It is **not** general RFC 5280 certificate path validation. It cannot establish whether a certificate is acceptable for a separate organization's certificate profile, and the generated test URI SAN is not a DNS hostname.

## Reporting a security concern

Do not attach live keys, passphrases or private user data to a public issue. Use the repository's private vulnerability reporting feature, when available, or contact the repository maintainer through an appropriate private channel. The maintainer should configure a real contact method before publishing.

## Lifecycle v0.4.0 RC2 boundary

Disabled by default; lifecycle access, fault access and private export are separate. Opt-in REST routes require authenticated Lifecycle scope; CA mutations and recovery issuance require administrator scope. Local CLI is a trusted administrator boundary, not a remote principal impersonation mechanism. Requests are bounded strict JSON with explicit idempotency keys. Durable request intents without receipts are not replayed automatically. Recipes are immutable typed data, not scripts, and runs advance explicitly one step at a time. Neither REST nor CLI authorizes actual network device control. Simulated device state is metadata in the Lifecycle repository, committed independently of the effect intent and confirmation. A real device, TLS, transport authentication, hardware-bound key ownership and distributed atomicity are not proven. SQLite is neither encrypted nor tamper-proof against the OS user. Preserve incomplete repositories for manual inspection.

The renewal path pins Normal objects in the signing transaction; CSR bodies, private keys, passphrases and tokens are not stored in Lifecycle. Apply and rollback validate the selected immutable Normal set, chain, real/evaluation time and recorded revocation/compromise before delivery and on reconciliation. Fresh random challenge proof is local simulation (or a trusted external signer callback); only its digest is recorded. Automatic rollback is disabled by default, and requires positive observation, an eligible historical target and fresh proof. An unknown effect is never a success and is not blindly redispatched. A no-receipt issuance may be abandoned only by an administrator who has actually stopped all other writers/signers; the explicit quiescence assertion is not an OS lock. Never delete orphan files automatically. A Normal change between separate repository transactions cannot be ruled out; reconcile and block rather than claim distributed atomicity. Stop services and back up all runtime artifacts before the checked lifecycle-only schema 1/2/3/4 to 5 upgrade.

RC2 marks compromised SPKIs across all generations and chains within the same lab, regardless of simulated time. An affected selected certificate is BLOCKED; no additional Normal revocation is written. The simulated device write checks the pinned clock inside its own SQLite write transaction. Scenario steps verify permitted pointer changes, operation receipts, exact clock transitions, pinned Normal references, issuer snapshots and attributed committed Lifecycle events. Detected drift stops the run as UNKNOWN, not PASS. A Normal snapshot and Lifecycle report commit remain separate observation boundaries, not a distributed lock.

Scenario/report state and receipts are not a cryptographic audit log against a hostile OS user. Public reports omit tokens, passphrases, raw private keys, CSR bodies and internal issuance idempotency identifiers. An expected UNKNOWN step can pass its assertion, but an interrupted runner step remains UNKNOWN and must not be redispatched. Use isolated disposable targets and do not expose the service to the internet. A trusted external signer may be injected only in-process by the application integrator; the default launcher has none.

Fault Store auxiliary SQLite files may disappear during normal commits; RC2 permits only absent sidecars and retains required-file, symlink, reparse, hardlink and file-type guards.

Final release evidence binds each job to its checkout commit and records test outcomes. It is not a cryptographic signature or independent approval. Review publication rights and secret exposure independently. See [assessment and release gates](docs/V040_FINAL_RELEASE_ja.md).

The simulated device endpoint's stored `health` is an observation history, not a current security verdict. Use a fresh target status `effective_health` for current evaluated safety; `device.health=CONFIRMED` can coexist with `effective_health=BLOCKED` after key compromise. Historical receipt replay does not authorize a new operation.

For a scenario, stop all external writers to the same disposable lab before starting and throughout the run. This is an operating requirement, not an enforced distributed lock. A Normal commit after the final Normal observation can remain outside the report's snapshot, even for the final step, so a historical PASS is not current safety. Re-read status and explicitly reconcile drift. The release does not guarantee distributed atomicity.


## v0.4.1 initialization boundary

Lifecycle opt-in creates a persistent empty `artifacts/lifecycle-repository.init.lock`. Cooperating processes acquire an OS lock before repository directory creation, migration and startup checks; the OS releases the lock after process exit. The lock file is not an initialization-success marker. Never delete or replace it while processes may be running. Missing or corrupt DBs in an existing repository are not recreated. Reject links, reparse points, hardlinks, nonempty lock files and other unsafe objects; fail closed on I/O errors or lock timeout. The supported scope is a local filesystem and cooperating v0.4.1 processes after an offline upgrade. Mixed-version concurrent initialization, malicious same-user file substitution, complete repository directory loss and Normal/Fault concurrent first initialization are not solved by this change. Existing operational isolation and TEST ONLY restrictions still apply.

## v0.5.0 WS-01
Communication is opt-in and isolated; no data-plane listener or worker is implemented. Trusted internal key use requires independent communication permission and private_export. Only encrypted Leaf material is returned internally after durable audit; no API/CLI key material output. See docs/V050_WS01_ja.md for recovery and limits. ChatGPT technical review and owner approval are the current governance; old approval facts are not rewritten.

## v0.5.0 WS-01-FIX01
Ordinary admission reserves page headroom for unresolved communication attempts. Existing intents reconstructed on reopen; recovery remains explicit. All cooperating writers must use the same FIX01 implementation and limits. Offline upgrade only; legacy quota deficits may require offline investigation if recovery cannot fit. This protects the configured SQLite database page quota, not physical disk space or all possible I/O failure. See docs/V050_WS01_FIX01_ja.md.

### SQLite sidecar unlink observations (v0.5.0.dev3)

A regular non-reparse optional sidecar observed with zero links is re-checked without following links, at most eight observations. Confirmed absence or a valid replacement regular file is accepted; persistent zero-link observations, unsafe replacement objects and I/O errors fail closed. The main DB, initialization lock and artifact files retain the original strict checks. This is not protection against malicious same-user filesystem substitution.

## v0.5.0 WS-02A internal native candidate
Loopback-only test worker, no public dispatch. Only encrypted disposable Leaf material, no CA keys. Explicit trust, peer policy, bounded worker/socket deadlines and shutdown. Do not declare offline quiescence until worker exit and temporary material have been inspected after supervisor loss. See docs/V050_WS02A_ja.md for limitations.

## v0.5.0 WS-02B
Fixed `communication-repository/native-runtime/slot-0..3` is managed by cooperative local supervisors and workers. Never delete, replace or manually reuse live leases. No PID-only termination. Cleanup requires both leases, checked ownership metadata and the exact allowed file names; an UNKNOWN attempt is not automatically closed. A v2 native FAIL is a confirmed certificate/policy rejection, not a scenario verdict; legacy observations are historical only. EOF/watchdog and bounded pipes are not OS sandboxing or a hard CPU/RSS guarantee. Hard OS hangs, untrusted local users, mixed-version access, disk exhaustion and physical secure erasure remain outside the supported boundary. See docs/V050_WS02B_ja.md.

## v0.5.0 WS-02C candidate
Single-peer is TEST ONLY, strictly literal IPv4 loopback, one accepted connection, fixed GET `/probe` or echo with a fresh challenge, explicit start/status/stop, 10s idle and 60s worker cap. Only the Lab endpoint is observed; never infer external DUT acceptance. Trusted Python entry only. The external endpoint supplies its own credential; only its public pinned cert is used by the Lab. Windows disposable slot DACL is protected and checked against the current user and SYSTEM, POSIX slot ownership/mode is checked. No plaintext private key, keylog, arbitrary URL/host or public dispatch. Live control requires the owning gateway process; on loss, existing lease recovery and explicit administrative recovery are required. OS/physical storage failure and hostile same-user processes are outside the supported boundary.

## v0.5.0 WS-02C-FIX01 candidate
Stop idempotency keys are committed before worker notification. Unconfirmed stop effects are UNKNOWN, never implicitly retried. Probe checks reject already available excess application bytes and positively identified data after TLS close-notify. Future-arriving bytes cannot be excluded before a response. The local cooperative-process and OS/storage limitations remain unchanged.
