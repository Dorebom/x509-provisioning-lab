# v0.2 REST API and CLI contract

## v0.3.0 release candidate integration

Normal endpoints retain `/api/v1`; version fields now report 0.3.0. Explicit empty CSR SAN extension is rejected (WS-00); absent extension can be supplied via valid API SAN. [Fault API/CLI contract](V030_WS04_ja.md) adds 12 operations, separate opt-in and scoped permissions. Normal issuance never accepts fault IDs or fault overrides.


Base `/api/v1`, JSON request/response except ZIP endpoints. Authenticated operations require `Authorization: Bearer <token>`. Set IDs are globally unique `cset-` + 32 lowercase hex characters, not display names. Logical lab/subject/issuer IDs are 1–48 lowercase ASCII characters matching `[a-z0-9][a-z0-9_-]{0,47}`. The immutable `issuer_generation_id` is `<issuer-id>-g001`, etc. The API contract is generated from Pydantic models, available at `/openapi.json`.

| Verb/path | Request | Authorization | Success |
|---|---|---|---|
| GET `/health` | none | public | 200 (process liveness) |
| GET `/ready` | none | public | 200 OK / 503 NOT_READY (repository integrity) |
| POST `/labs` | `lab_id`, `hierarchy` | admin | 201 |
| GET `/labs` | none | admin/scoped | 200 |
| POST `/labs/{lab}/root-ca` | `RootCreate` | admin | 201 |
| GET `/labs/{lab}/root-ca` | none | lab | 200 |
| POST `/labs/{lab}/issuers` | `issuer_id`, optional `name`, validity | admin | 201 |
| GET `/labs/{lab}/issuers` | none | lab | 200 |
| POST `/labs/{lab}/issuers/{issuer}/renew` | `key_mode`, validity | admin | 201 |
| POST `/labs/{lab}/issuers/{issuer}/revoke` | `issuer_generation_id`, `reason` | admin | 200 |
| POST `/labs/{lab}/certificate-sets` | `Issue` | lab | 201 |
| GET `/labs/{lab}/certificate-sets` | none | lab | 200 |
| GET `/labs/{lab}/audit` | none | admin | 200 |
| GET `/certificate-sets/{id}` | none | lab | 200 |
| GET `/certificate-sets/{id}/bundle?format=pem` | format `pem` or `der` | lab | 200 ZIP |
| POST `/certificate-sets/{id}/export` | `Export` | lab, private permission for key | 200 ZIP |
| POST `/certificate-sets/{id}/verify` | `Verify` | lab | 200 |
| POST `/certificate-sets/{id}/renew` | `Renew` | lab | 201 |
| POST `/certificate-sets/{id}/revoke` | `reason` | lab | 200 |

All request models reject unknown fields. Tokens must have 32–4096 ASCII characters in the inclusive range 33–126 (no spaces). Boolean fields accept JSON true/false only. `/ready` runs SQLite quick/foreign-key checks and checks repository directory coverage plus file hashes; no certificate expiry, revocation or remote-device check is implied. This is an on-demand, potentially O(total artifact bytes) check, not a high-frequency polling endpoint. Admin token can access all labs and export Leaf private keys. Scoped tokens can perform Leaf issue/list/get/verify/renew/revoke in configured labs; private export requires `private_export: true`. Administrative CA creation, renewal/revocation and audit require admin. No API accepts a CA private key/passphrase, sets a server storage path, or returns a CA private key.

## Validity fields shared by issuance and renewal

- `validity_seconds`: integer 1–315360000 (3650 days), mutually exclusive with `not_after`.
- `not_before`, `not_after`: timezone-aware ISO 8601 timestamps in `YYYY-MM-DDTHH:MM:SS[.ffffff](Z|±HH:MM)` form. Offsets must be valid and UTC conversion must fit datetime range. Numeric timestamps, missing offsets and invalid dates are rejected. Issued certificate times are serialized in UTC with second resolution.
- `backdate_seconds`: integer 0–86400, mutually exclusive with `not_before`; default 0.
- Defaults: Root=3650 days, Intermediate=1825 days, Leaf=365 days. Duration is measured from `max(issue_time, requested_not_before)`; backdate extends earlier start, not the expiry.
- Normal issue accepts future starts but rejects already expired intervals. Parent CA must be valid at issuance. Child range is clamped to parent range. Result includes `requested_not_before`, `requested_not_after`, actual `not_before`/`not_after` and `validity_adjusted`.
- Leaf renewal with no expiry specification retains original requested lifetime; intermediate renewal with no expiry specification uses the intermediate default.

## Issue body

```json
{
  "subject_id": "device-001",
  "issuer_id": "device-ca",
  "kind": "dut",
  "role": "client",
  "key_source": "generate",
  "key_algorithm": "EC-P256",
  "validity_seconds": 300,
  "subject": {"common_name": "device-001", "organization": "Local Lab"},
  "san": [{"type": "URI", "value": "urn:lab:device:001"}]
}
```

`kind`: `dut`, `peer`, `other` (classification only); `role`: `client`, `server`, `dual` (default client); `issuer_id`: `root` only in direct lab, otherwise a registered intermediate. Optional `issuer_generation_id` selects a specific generation; default latest generation, without fallback if expired/revoked. `subject` optional, CN defaults to subject_id; O/OU optional. Subject attributes 1–64 UTF-8 bytes. SAN supports at most 32 distinct URI/DNS/IP entries, no DNS wildcards. Generated client with omitted SAN uses `urn:x509lab:test:subject:<subject_id>`; server/dual require DNS/IP SAN. KU and BC fixed to the safe normal profile, EKU follows role.

External CSR: set `key_source: "csr"` and exactly one of `csr_pem` or `csr_der_b64`. Only P-256/SHA-256 signed CSR and unique CN/O/OU attributes, SAN extension allowed. CSR CN matches subject_id if explicit subject is absent; if present, CN/O/OU values match explicit subject. If CSR includes SAN and API specifies SAN, they must match as a set. A present SAN extension must contain at least one GeneralName (WS-00 / QA-01). An explicitly empty extension is rejected with `INVALID_SAN` (HTTP 400), even with a valid API SAN; stored invalid CSR verification returns 400 and issuance/renewal replay returns 409. Read/list/export remain available for inspection. If CSR omits SAN, the authorized API request supplies it. Public subject fields retain trimming; signed CSR CN/O/OU values accepted from the CSR are preserved exactly in storage and during renewal. No private-key retention/export in CSR mode. Unsupported extension requests are rejected rather than copied blindly.

`Issue` returns a manifest with actual `certificate_set_id`, `generation`, `display_name`, issuer logical ID/generation/object ID, Root and issuer fingerprints, leaf serial/fingerprint, times, role, SAN, `key_exportable`, `bundle_url`, and public artifact hashes. No secret bytes. Reissuing the same subject through the issue endpoint is a conflict; use renew.

### Normal SAN syntax (v0.2.2)

For API fields and signed CSR SAN entries, require 1–1024 printable ASCII characters, no whitespace/control characters. URI requires a scheme and a nonempty hierarchical or opaque part, RFC 3986 component characters and well-formed percent triplets. Authority requires a multi-label ASCII DNS hostname or IP address (IPv6 bracketed), optional decimal port 0–65535; HTTP(S) requires authority. Empty hosts/ports, single-label authority hosts, IPvFuture, scoped IPv6 and percent-encoded hostnames are rejected by the restricted lab profile. URI text is preserved exactly; no network lookup, decoding or scheme-specific semantic validation. DNS supports ASCII labels including a single-label `localhost`, with lowercase conversion and removal of at most one trailing root dot; reject extra dots, empty labels and wildcards. IP requires a single IPv4/IPv6 address without zone ID, CIDR, brackets or port. Duplicate normalized entries are rejected. See [v0.2.2 normal profile](V022_NORMAL_PROFILE_ja.md).

A signed CSR cannot bypass these checks, even when the API request supplies a valid SAN override. Normal issuance and renewal reject malformed SAN with `INVALID_SAN` (400); JSON model violations are 422. Verify checks actual signed SAN, not only metadata equality. Old stored bytes are retained; GET/list and export still work for legacy malformed SANs if storage integrity is intact. These operations and readiness are not certificate verification.

## Renew and export

`Renew`: `key_mode` `new` (default), `reuse`, `csr`; optional issuer_id and issuer_generation_id, validity fields and exactly one CSR input when `csr`. Renew latest Leaf generation only. Existing external identity requires CSR renewal, rather than changing its ownership silently. Reuse forbidden when old Leaf is revoked. Issuer renewal supports `new`/`reuse`; generates a new certificate generation, old generation immutable. No automatic rebinding of old leaf sets.

`Export`: `{ "format": "pem", "include_private_key": false, "key_encryption": "encrypted" }`. Key output requires explicit authorization and generated Leaf key. `unencrypted` only with explicit private export; stored keys remain encrypted. ZIP contains manifest and Leaf, Root, optional intermediate, CSR, plus concatenated Leaf+intermediate PEM for PEM output. DER output has separate binary objects. Export is deliberately allowed for old/expired/revoked material for controlled tests; it verifies file integrity, not current trust status. `status` remains the issuance-time snapshot (`ISSUED`); `revoked_at`, `revocation_reason` and `export_state` record export-time revocation metadata for the leaf and pinned issuer/root. `export_state.chain_validation_performed` is false; run verify for trust status. `verify` is a separate operation.

`Verify`: `{ "at": "2026-12-05T12:00:00Z", "time_untrusted": false, "check_key": true }` (at omitted means now). Requires a valid pinned chain and local non-revoked state at time. For generated Leaf, `check_key` proves possession; external CSR returns `EXTERNAL_KEY_NOT_AVAILABLE`. `check_key:false` returns `NOT_REQUESTED`. This is a lab-profile validator, not general RFC 5280 path discovery or peer-ID verification.

`Revoke`: reason `lab-simulated-revocation` (default), `key-compromise`, `superseded`, `ca-compromise`. Issuer revocation targets exact generation. No CRL/OCSP; no automatic effect on external TLS stacks. Revocation time is considered when verifying historical timestamps.

## HTTP errors and retries

Failure body: `{"status":"FAIL","test_only":true,"reason_code":"...","detail":"..."}`. 400 invalid input/policy, 401 token missing/incorrect, 403 unauthorized, 404 absent object, 409 conflict/invalid state, 422 JSON/model mismatch, 500 repository/internal failure. Errors do not echo CSR/private inputs. HTTP successful operations return the resource/validation data. All responses set no-store.

Mutating operations accept optional `Idempotency-Key` (1–128 printable ASCII, no spaces). Scope is actor + lab + operation (including target ID when appropriate) + key. Identical request replays first verify the stored resource and pinned issuer/root artifacts (existence and hashes), then return the stored original result and status, not current state. Missing/corrupt replay resources fail closed, with no regeneration or overwrite. Since v0.2.2 issuance/renewal replays also validate the stored Leaf/CSR/manifest SAN against the normal profile. Invalid stored SAN rejects replay with HTTP 409 (no regeneration). Expiry or revocation alone does not change the historical response. A replay checks persisted artifacts, not the raw original input; historically normalized DNS input that produced valid artifacts retains its replay behavior. Different request with the same key is a 409 conflict. Key records persist with repository (no TTL in v0.2). Export, verify, reads do not use idempotency. Write operations serialize through SQLite `BEGIN IMMEDIATE`. If the API returns conflict after a network failure, retry using the same idempotency key used originally.

## CLI correspondence

`python run_x509lab_v2.py <command> [--lab ...] [--issuer ...] [--id ...] [--json-file request.json]` uses the same service and Pydantic models. `create-lab`, `create-root`, `create-issuer`, `issue`, `renew`, `renew-issuer`, `revoke`, `revoke-issuer` accept `--idempotency-key`. `labs`, `root`, `issuers`, `sets`, `info`, `audit`, `verify`, `export` mirror API functions. Export requires `--out <new filename.zip>` under `artifacts/exports`. CLI JSON envelope PASS/FAIL; exits 0/2 for commands, argparse handles invalid syntax. CLI is trusted local OS-user administration (no bearer token needed). `serve` starts API; `run_server.py` is its shortcut. Legacy CLI syntax/profile remain compatible; `artifacts/v2-repository` and `artifacts/exports` are reserved (including case variants), and symlinks/reparse points are rejected.
