# v0.2 design, security boundary and decisions

## v0.3.0 extension

Normal schema 2 and CA engine are preserved. See [fault isolation and transport design](V030_WS04_ja.md), [integration evidence](V030_WS05_ja.md), [release candidate design](V030_WS06_ja.md). Historical v0.2 notes below are retained.


## Scope and origin

Device-development lab, not production CA. User requirements: common Root and distinct intermediate CAs for DUT and Peer, both certificate sets issued by API. Baseline: commit `9fa8661d6f0360adda41e5e3e61b2dd98233f07c`. See `BASELINE_VERIFICATION.json` for all 25 Git blob SHA comparisons. The source was retrieved/reconstructed through the GitHub connector because direct clone and the new user attachment were unavailable. Git history is not included; the baseline content is byte-identical before changes. No remote changes were made.

```mermaid
flowchart LR
  CLI[Legacy CLI] --> Legacy[Legacy core v1]
  NewCLI[V2 CLI] --> S[Service]
  API[FastAPI / Bearer auth] --> S
  S --> P[PKI / P-256]
  S --> DB[(SQLite)]
  S --> FS[Immutable artifacts]
  P --> R[Root CA]
  R --> A[Intermediate A]
  R --> B[Intermediate B]
  A --> DUT[DUT Leaf]
  B --> Peer[Peer Leaf]
```

In v0.2.0 the legacy core/CLI/test modules retained their original bytes. In v0.2.1 legacy CLI/core path checking is hardened; command syntax, test profile and existing non-reserved directories remain compatible. New `v2` modules have separate data schema and storage. No migration of legacy artifacts. `direct` v2 lab supports root-issued Leaf; `intermediate` v2 lab requires intermediate-issued Leaf. A lab is created with fixed hierarchy; changing it requires a new lab. Root renewal/import not implemented.

| Role | BC | KU | EKU | AKI/SKI |
|---|---|---|---|---|
| Root direct | CA=true, pathLen=0 | keyCertSign/crlSign | none | self |
| Root intermediate | CA=true, pathLen=1 | keyCertSign/crlSign | none | self |
| Intermediate | CA=true, pathLen=0 | keyCertSign/crlSign | none | root |
| Leaf | CA=false | digitalSignature | clientAuth/serverAuth/both | issuer |

All P-256 ECDSA/SHA-256; BC/KU critical, other extensions noncritical; identity SAN URI/DNS/IP. Normal issuance never issues a CA below an intermediate. Role/SAN/subject/validity configurable, arbitrary extension/algorithm/profile editor belongs to subsequent version. Root validity checked explicitly by lab verifier; TLS stack trust-anchor behavior may differ.

## Data model

`artifacts/v2-repository/lab.sqlite3` contains `labs`, `objects`, `idempotency`, `audit`; `PRAGMA user_version=2`. `objects.id` is a UUID-based opaque ID, uniqueness `(lab,kind,logical,generation)`. A set is permanently bound to the exact root and issuer object IDs, their fingerprints, and snapshot cert bytes. `objects/<id>` contains immutable `manifest.json`, public artifacts and encrypted PKCS#8 as applicable. Root/intermediate encrypted key file `ca.key.pem` never exported by API. Private-key artifact integrity checked using DB-only hashes; public manifest contains public artifact hashes only. Revocation and audit are DB metadata, not changes to certificate bytes.

Writes are serialized by SQLite `BEGIN IMMEDIATE`. File writes use exclusive creation, fsync, a staging directory and rename, then DB publication. Commit is the visibility point; an exception before commit rolls back DB and removes only directories created by that operation. Crash between file publication and DB commit may leave an orphan. Startup verifies DB schema, SQLite integrity and exact object directory IDs; rejects orphan/missing directories instead of automatically deleting or adopting them. Since v0.2.1, startup and `/ready` also check every stored object file hash and manifest against its database record (O(total artifact bytes)); objects are checked again when consumed. This is storage integrity, not certificate validity, revocation or SAN profile compliance. No automatic recovery tool, backup scheduling, tamper-proof audit, hostile multi-user security, or guarantees against coordinated DB/file tampering. Stop writers before backup/restore. The same host OS user is trusted; apply OS ACLs, especially on Windows.

## API authentication and key management

Server loads environment values on startup: `X509LAB_ROOT_CA_PASSPHRASE`, `X509LAB_INTERMEDIATE_CA_PASSPHRASE`, `X509LAB_SUBJECT_PASSPHRASE`, `X509LAB_API_TOKEN`. Optional `X509LAB_LAB_TOKENS_JSON` is an array of objects with exactly `token`, `actor`, `labs`, `private_export` fields. Example shape (replace placeholder locally):

```json
[{"token":"REPLACE_WITH_RANDOM_32_PLUS_ASCII_TOKEN","actor":"lab-operator","labs":["lab01"],"private_export":false}]
```

Tokens 32–4096 printable ASCII characters excluding spaces, distinct token and actor IDs; compared via SHA-256 digest and constant-time equality. Root/Intermediate/Leaf passphrases distinct configuration slots; v0.2 supports one passphrase per role across repository, not separate passwords per issuer or per subject. Separate actual keys per issuer and leaf. Encrypted on disk; password values reside in server memory during process lifetime, private signing key is decrypted per operation, not a long-lived signer cache. To lock Root, restart server without its passphrase. The encrypted root key file remains part of local storage (not a physically offline root). Token/secret rotation requires process restart. Local CLI accesses same storage as trusted OS user. Token roles are lab scoped, not individual-identity scoped. Logs omit request bodies/secrets, responses `Cache-Control: no-store`. Admin authority is intentionally powerful. No production registration authority, HSM/TPM key protection, enrollment attestation, automatic remote device bootstrap or rate-limiting. LAN exposure is explicit and requires API TLS cert/key; isolate LAN and configure client trust. Root used for lab-issued certificates is not automatically trusted by API clients. Swagger CDN dependency is optional at runtime; OpenAPI JSON and direct HTTP clients work offline after installing dependencies.

## Lifecycle and verification

Root creation once per lab. New intermediate CSR/key generated locally and signed by Root. Leaf via intermediate or direct mode; normal issuance never allows missing CA, revoked issuer, unsupported CSR profile or overwrite. `renew` creates immutable new generation; latest issuer default, specific generation can be requested. Old certificate chain remains unchanged. Same-key issuer renewal creates a different cert fingerprint; old sets stay pinned to old issuer cert, even when the public key is identical. A real CA key compromise can affect all same-key generations: lab revoke is by generation, so explicitly revoke all affected generations if simulating compromise. Revocation local DB only; real TLS stack does not consult it. Verification at selected timestamp checks role, identity/CSR binding, signatures, CA constraints and pinned chain, validity, fingerprints, revocation and available Leaf key possession. External CSR proves possession at request signing, not fresh possession of the real device. Export old/invalid certificates allowed intentionally for debug; verify separately. Dedicated malformed-certificate generation is v0.3, TLS server simulator is v0.4, GUI v0.5, batch/scenario automation later.

## Decisions made for this implementation

- F01–F11 (normal-profile portion), F13–F25, F33–F36 and F38 delivered. F12 batch API and F26–F32, F37 deferred as planned; minimal real TLS handshake is a test, not a product Peer simulator.
- Retain separate legacy CLI rather than altering v1 profile. V2 `run_x509lab_v2.py` uses JSON inputs to share contracts with API. No external CSR intermediate enrollment (intermediate generated locally); Leaf external CSR is supported.
- CA generations use logical ID + generation plus UUID; same subject uses `renew` for new Leaf generations. No automatic install to device; deliver files/API only.
- Default CA passwords are not included; runtime configuration via environment, no remote password input. One passphrase per key role; LAN requires explicit TLS cert/key.
- Immutable artifact + SQLite transaction; fail-closed recovery on orphan rather than destructive automated repair. Historical audit persisted locally. No automatic deletion/GC/expiry cleanup in this version.
- CLI/API share one database; OpenAPI generated from strict Pydantic. CI matrix maintained Windows/Ubuntu × Python 3.11/3.13; new CI runs require GitHub upload. Current dependency versions pinned to installed tested versions.

## v0.2.1 hardening

See [AS-01–AS-10 changes and upgrade procedure](V021_HARDENING_ja.md). The SQLite schema remains version 2. Liveness is independent of readiness; repository scans check file hashes, not certificate validity. Persisted external CSR subject values are preserved without applying public-request whitespace normalization a second time. The normal PKI engine remains separate from planned v0.3 fault generation.

## v0.2.2 normal SAN profile

The v2 normal profile uses a shared, side-effect-free SAN grammar module for generated and external CSR issuance, renewal, certificate verification, and issuance/renewal replays. URI syntax follows the RFC 3986 component grammar with the RFC 5280 authority-host rule and documented lab restrictions. DNS removes at most one trailing root dot and lowercases; scoped IP addresses are rejected. Existing stored bytes and schema remain unchanged. Legacy invalid SANs are rejected by verify and issuance/renewal replay, but may be retrieved/exported for inspection. Startup/readiness only checks repository integrity. See [profile and upgrade details](V022_NORMAL_PROFILE_ja.md).
