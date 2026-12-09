# Local runtime output — not for source control

All generated CA keys, subject keys, CSRs, certificates, provisioned copies, and metadata live under `artifacts/<root-name>/`.

**Never commit, share, or archive the full `artifacts/` tree.** Use `scripts/package_source.py` to build a source-only release. The CA and subject keys are encrypted, but remain sensitive. This project does not provide OS-user isolation, a hardware-backed key store, a publicly trusted CA, or network revocation services.

## v0.2

The v0.2 service uses `artifacts/v2-repository/` for database and immutable artifact directories, and `artifacts/exports/` for CLI exports. Keep these out of Git. Do not use `v2-repository` or `exports` as a legacy lab root.

## v0.4.0 WS-02

`artifacts/lifecycle-repository/` is reserved for independent lifecycle metadata. Explicit opt-in creates it; an existing incomplete directory must be preserved and inspected, not reset. No certificate material belongs there.

WS-02 upgrades an exact, healthy Lifecycle Schema 1 repository to Schema 2 transactionally. Back up the entire repository offline first. No Normal/Fault schema change; downgrade is not supported.


## v0.4.1

`artifacts/lifecycle-repository.init.lock` is a reserved, empty synchronization file, created only on Lifecycle opt-in. It is persistent, not a stale-PID marker. Do not delete, replace, or use it as a lab root. Stop all processes before backup/upgrade/inspection. A lock released by a crashed process does not authorize replacing an incomplete DB. Never include it in source distribution.

Communication WS-01 reserves communication-repository/ and communication-repository.init.lock. Created only when explicitly enabled. Never delete or replace the lock while any participating process is running. Existing incomplete DB is rejected; investigate offline. No worker or TLS port is started in WS-01.
