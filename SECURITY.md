# Security considerations

WS-04 exposes the lab-only Fault Injection API only after explicit opt-in. Ordinary scoped tokens cannot invoke it. Never grant fault or private-export permission to untrusted users; use a dedicated private network and test-only trust anchors. See [fault API security and operation](docs/V030_WS04_ja.md). Do not export CA private keys; Leaf-key ZIPs remain sensitive. Fault mode is not a production CA or an isolation boundary against hostile local OS users.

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
- Use `python scripts/package_source.py`, which applies a source-file allowlist and scans for credential-like content. Verify a candidate with `python scripts/verify_archive.py PATH_TO_ZIP --canonical` (RC2 and later): canonical reserialization must match the complete input bytes, including local headers and archive boundaries. The legacy mode without `--canonical` is not a release gate. This is structural/content integrity, not publisher authentication or a guarantee that all possible secrets are absent; compare a trusted external SHA-256 or signature as well. Only process appropriately sized source archives from trusted origins. A generated final-format receipt is not independent release approval; use the approved commit and release evidence as described in the [final release guide](docs/V030_FINAL_RELEASE_ja.md).
- Treat passphrases and generated key files as sensitive even though they are intended for testing.
- Interactive hidden prompts are preferred. Environment-variable secrets are suitable only for isolated throwaway CI fixtures.

## Limits of validation

Validation checks a pinned, single-root test certificate chain, expected critical extensions, P-256 keys, ECDSA signatures, validity windows, local denylist and challenge-response key possession. It is **not** general RFC 5280 certificate path validation. It cannot establish whether a certificate is acceptable for a separate organization's certificate profile, and the generated test URI SAN is not a DNS hostname.

## Reporting a security concern

Do not attach live keys, passphrases or private user data to a public issue. Use the repository's private vulnerability reporting feature, when available, or contact the repository maintainer through an appropriate private channel. The maintainer should configure a real contact method before publishing.

## Lifecycle WS-03 development boundary

Disabled by default. `lifecycle_access` is separate from fault and private export. Readiness only over HTTP and CLI; no public lifecycle mutations yet. Local trusted code uses typed metadata and scoped gateway methods; no credential payloads are stored. The SQLite file is not encrypted or tamper-proof against the OS user. Preserve incomplete repositories for manual inspection. No real-device control.

WS-03 pins and revalidates Normal objects in the signing transaction, commits an operation intent before signing and reconciles a committed Normal receipt without redispatching ambiguous requests. The CSR is supplied by the caller; only its request hash is retained in Lifecycle. No device proof, apply or rollback, and no public mutation endpoints. Known compromised SPKIs in the same lab are refused in renewal chains. Normal/Lifecycle transactions do not overlap: concurrent external edits can require reconciliation; there is no distributed atomicity. A historical simulated time cannot authorize use of a recorded revoked object or a not-yet-valid real-time issuer. Stop and back up the repository before the checked lifecycle-only schema 1/2 to 3 upgrade.
