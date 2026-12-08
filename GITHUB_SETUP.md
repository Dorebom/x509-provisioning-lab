# GitHub release setup

> Historical v0.3.0 release instructions below. For v0.4.0.dev6 WS-06 FIX01, use a development branch and [WS-06 FIX01](docs/V040_WS06_FIX01_ja.md). Historical-source compatibility requires full Git history or explicitly supplied pinned extracted sources. Do not create a final release tag.

Repository: `Dorebom/x509-provisioning-lab` · [Releases](https://github.com/Dorebom/x509-provisioning-lab/releases)

**Description:** Local Python X.509 test CA, multi-CA issuance and controlled certificate fault-injection lab.

**Topics:** `python`, `x509`, `pki`, `cryptography`, `certificates`, `csr`, `testing`, `provisioning`

**Final tag:** `v0.3.0` (only after the final gates). Optional historical candidate tag: `v0.3.0-rc2`.

## Publication requirements

1. Review publication rights, license attribution, security reporting channel, and all tracked files; generated credentials and runtime data must not be tracked.
2. Close the RC1 archive review with RC2 fix evidence; obtain independent assessment of the final diff. See [RC2 guide](docs/V030_WS06_RC2_ja.md).
3. Merge the approved changes into `main`. Run the strict matrix on that exact commit; confirm all five jobs, `revision=FINAL`, `work_package=WS-06`, and the actual ZIP/receipt comparison.
4. Preserve the final `x509lab-v0.3.0-validated-source` CI artifact and the four job logs externally. Confirm its checksum, source commit, final independent approval and publication permission; do not insert final evidence back into the packaged source.
5. Create annotated tag `v0.3.0` on the approved main commit; create a GitHub Release with the canonical ZIP, receipt, matrix-validation JSON and external checksum list. GitHub's automatic Source code assets are not the canonical ZIP.

Use the detailed [final release procedure](docs/V030_FINAL_RELEASE_ja.md) for commands and abort conditions. The packaging tool does not approve a release; no tag or publication is created by CI.
