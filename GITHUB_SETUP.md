# GitHub release setup

Current final release format: `0.4.0` (WS-07). Follow [Final release and approval procedure](docs/V040_FINAL_RELEASE_ja.md) for the exact gates and commands. Historical v0.3.0 release procedure: [V030_FINAL_RELEASE_ja.md](docs/V030_FINAL_RELEASE_ja.md).

Repository: `Dorebom/x509-provisioning-lab` · [Releases](https://github.com/Dorebom/x509-provisioning-lab/releases)

Description: Local Python X.509 test CA, multi-CA issuance, controlled certificate faults and simulated certificate lifecycle lab.

Topics: `python`, `x509`, `pki`, `cryptography`, `certificates`, `csr`, `testing`, `provisioning`, `lifecycle`.

Final tag: `v0.4.0` (only after the final gates).

1. Review publication rights, MIT license attribution, security reporting channel and tracked source for secret exposure. Complete or explicitly approve exceptions for prior G03 administrative items. Record design owner approval of documented observation limits and operating conditions, plus external independent assessment on the exact final diff.
2. Apply the finalization patch on `release/v0.4.0` from the pinned RC2 commit. Confirm new four matrix jobs and reproducible-release, revision `RELEASE_FINALIZATION`, 535 required IDs, actual three historical source evaluations. Create a PR into `main`; review the complete final diff. After approval merge and run CI on the actual main commit.
3. Retrieve `x509lab-v0.4.0-validated-source` from the approved main CI. Verify `SOURCE_COMMIT.txt`, `SHA256SUMS`, canonical ZIP, receipt, manifest and all matrix evidence. Preserve the exact bytes. Record independent approval and publication authorization outside the ZIP.
4. Tag the approved main commit `v0.4.0`, never move an existing tag. Require tag CI all five jobs and verify the tag's source archive bytes against main. Draft the Release; attach the five validated assets (canonical ZIP, receipt, matrix-validation.json, SOURCE_COMMIT.txt, SHA256SUMS). Verify the uploaded files and publish only after gates are satisfied. No automatic publication in CI.

A receipt marked `EXTERNAL_APPROVAL_REQUIRED` is final-format build metadata, not a release approval. GitHub's automatic source archives are not the canonical source ZIP. Do not rewrite evidence or substitute an unverified regenerated archive.
