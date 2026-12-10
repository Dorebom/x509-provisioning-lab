# GitHub release setup

Current final release format: `0.4.1`. Follow [Patch release and approval procedure](docs/V041_RELEASE_ja.md) for the exact gates and commands. Historical v0.3.0 release procedure: [V030_FINAL_RELEASE_ja.md](docs/V030_FINAL_RELEASE_ja.md).

Repository: `Dorebom/x509-provisioning-lab` · [Releases](https://github.com/Dorebom/x509-provisioning-lab/releases)

Description: Local Python X.509 test CA, multi-CA issuance, controlled certificate faults and simulated certificate lifecycle lab.

Topics: `python`, `x509`, `pki`, `cryptography`, `certificates`, `csr`, `testing`, `provisioning`, `lifecycle`.

Final tag: `v0.4.1` (only after the final gates).

1. Review publication rights, MIT license attribution, security reporting channel and tracked source for secret exposure. Complete or explicitly approve exceptions for prior G03 administrative items. Record design owner approval of documented observation limits and operating conditions, plus external independent assessment on the exact final diff.
2. Apply the patch on `release/v0.4.1` from the pinned v0.4.0 main/tag commit. Confirm four new matrix jobs and reproducible-release, revision `RELEASE_QUALITY_INIT_FIX`, 555 required IDs, actual four historical source evaluations. Reassess both PR #3 review findings. Create a PR into `main`; review the complete final diff. After approval merge and run CI on the actual main commit.
3. Retrieve `x509lab-v0.4.1-validated-source` from the approved main CI. Verify `SOURCE_COMMIT.txt`, `SHA256SUMS`, canonical ZIP, receipt, manifest and all matrix evidence. Preserve the exact bytes. Record independent approval and publication authorization outside the ZIP.
4. Tag the approved main commit `v0.4.1`, never move an existing tag (including v0.4.0). Require tag CI all five jobs and verify the tag's source archive bytes against main. Draft the Release; attach the five validated assets (canonical ZIP, receipt, matrix-validation.json, SOURCE_COMMIT.txt, SHA256SUMS). Verify the uploaded files and publish only after gates are satisfied. No automatic publication in CI.

A receipt marked `EXTERNAL_APPROVAL_REQUIRED` is final-format build metadata, not a release approval. GitHub's automatic source archives are not the canonical source ZIP. Do not rewrite evidence or substitute an unverified regenerated archive.

## Current development: v0.5.0 WS-01
Use dev/v050-ws01 at the fixed FIX01 commit 586b075f1ac365e1714de6a0e4bac2bb37548a3b for FIX01-CI01. The previous release instructions below are historical. Matrix revision COMMUNICATION_RECOVERY_CAPACITY_FIX01_CI01; use the x509lab-v0.5.0-ws01-fix01-ci01-validated-source artifact. ChatGPT R2 re-review + owner approval; do not automatically request Copilot. See docs/V050_WS01_FIX01_CI01_ja.md and docs/V050_WS01_FIX01_ja.md.

## Current development candidate: WS-02A
Branch dev/v050-ws02a from owner-approved WS-01 commit 98eebac488b86d114ac89e1cc3f5f14b2c308fc0. Apply only the matching patch. Revision COMMUNICATION_NATIVE_TLS_WS02A, 610 mandatory IDs, final artifact x509lab-v0.5.0-ws02a-validated-source. Candidate only; original WS-02 ticket reconciliation and R2/owner approval remain pending.

## Current development candidate: WS-02B
Continue `dev/v050-ws02a` from CI-validated commit `71cd833d2521947f9f1948437d1934c156beb552` (tree `8b96d0578419ed8c2a4a243ec9188e749a475101`). Apply the matching patch with `git apply --index --check` before applying, verify the provided new tree, commit and push. Revision `COMMUNICATION_NATIVE_TLS_WS02B`, 623 mandatory IDs (Ubuntu 621 PASS/2 permitted SKIP; Windows 623 PASS/0 SKIP), final artifact `x509lab-v0.5.0-ws02b-validated-source`. WS-02 owner approval remains HOLD; no merge/tag/publication.

## Current development candidate: WS-02C
Continue `dev/v050-ws02a` from CI-validated WS-02B commit `f037a69cd9b8ed5c9e21f14547afa8e728b4b56d` (tree `4e42b49abf55b6811a3aa94ed084ad8794b89b8c`). Verify the patch SHA-256, use `git apply --index --check`, apply and verify tree, commit and push. Revision `COMMUNICATION_NATIVE_TLS_WS02C`, 639 mandatory IDs (Ubuntu 637 PASS / 2 permitted SKIP; Windows 639 PASS / 0 SKIP), final artifact `x509lab-v0.5.0-ws02c-validated-source`. CI and R2/owner gate remain required; no merge/tag/publication.

## Current development candidate: WS-02C-FIX01
Continue `dev/v050-ws02a` from CI-validated `9db152290ca26a298a106cbff270414b97b90f6b` (tree `b2dea7fcf0e9724dc565ffdfe9bde24b99841d5a`). Verify patch checksum and applied tree, commit and push. Revision `COMMUNICATION_NATIVE_TLS_WS02C_FIX01`; 650 required IDs (Ubuntu 648 PASS / 2 permitted SKIP; Windows 650 PASS / 0 SKIP). Artifact `x509lab-v0.5.0-ws02c-fix01-validated-source`. No merge/tag/publication before approval.
