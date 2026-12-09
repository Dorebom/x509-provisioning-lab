# v0.4.0 — Final Release / Release Finalization & Documentation

TEST ONLY. 正式版形式 `0.4.0`。`EXTERNAL_APPROVAL_REQUIRED` は外部承認が必要なビルド識別であり、公開済み・承認済みを意味しない。

## 1. 固定ベースライン・Assessment

- RC2 commit `51361d06ace32d69ae084dd02a809d33a87d2ea8`、tree `ef16cf4b414bfd2f78bdff5f673e07c567a7c6ce`。canonical ZIP SHA-256 `7c6855ea5fdd54e89f79b0086f9e6eb111d04e2db97e229ff1dc3be536bf9960`。
- [CI 48193079606](https://github.com/Dorebom/x509-provisioning-lab/actions/runs/48193079606) 全5ジョブPASS。Windows 532 PASS、Ubuntu 530 PASS/Windows専用2 SKIP。RC2実Artifact 16233302540。旧CIはベースライン証跡のみ。
- RC2再評価：IA-R01（共有鍵漏洩）、IA-R02（時計競合）、IA-R03（シナリオ整合性）は文書化済み境界内で解消。Fault Storeの補助ファイル競合も解消。再評価で新規再現済みP0は0件、RC3不要と判断。34重点試験、6負対照、7境界プローブの根拠は外部Assessment証跡に保持。実装者側AIによる再評価であり第三者承認ではない。
- RC2のランタイム機能は維持し、version識別を `0.4.0` に変更。Readiness stage WS07、Normal/Fault/Lifecycle schema 2/1/5、24 Fault profiles、canonical-stored-v1、既存API/CLI・認可契約は変更しない。既存Lifecycle schema 1〜4から5への移行を維持。RC2からのmigration不要。停止・バックアップのうえ移行。downgrade未保証。

## 2. 必須運用条件・残存事項

IA-RC2-01: Normal DB最終観測とLifecycle DB結果保存は別transaction。RC2 Assessment A04/A07では最終観測直後の外部発行により履歴Step/Run PASSと現在BLOCKEDが共存した。最終Stepでも同様。次回操作ではdriftを検出し後続を停止する。Run全期間の外部writer排除は実装していない。**専用の使い捨てLabで、Run開始前から終了まで同一Labの他のwriterを停止する**ことを必須とする。別のAPI/CLIによる発行、失効、CA選択、時計変更等を含む。試験結果は観測時点の証跡であり現在の安全性を保証しない。設計責任者がこの制約を明示承認すること。分散原子性の追加要求がある場合は別開発とし、未達のまま公開しない。

IA-RC2-02: `GET /api/v1/lifecycle/labs/{lab}/targets/{kind}/{logical}/device` の `health` は保存された観測状態。漏洩後もCONFIRMEDが残り得る。現在の評価は新規 `GET .../targets/{kind}/{logical}` の `effective_health`、または `python run_x509lab_v2.py lifecycle status --lab lab --kind leaf --logical dut` で確認。BLOCKEDやdriftの場合は新規操作を止め、明示的に再照合する。過去Receiptの再送も現在の安全性の証明ではない。A06の表示差異に対応してREADME英日、SECURITY、Lifecycle操作ガイドに明記した。APIフィールド名や戻り値は変更しない。

- Step/Run PASSは期待結果（意図した異常を含む）との観測時点の一致。実機適用成功とは異なる。未知の結果を成功とみなさず、明示復旧を使う。
- 明示有効化と独立認可を維持。実機DUT・ハードウェア鍵所有証明・商用CA・Root更新・分散トランザクション・SQLite暗号化・同一OSユーザーの敵対改ざん防止は対象外。外部CSRの適用には信頼済み組込みSignerが必要（既定ランチャーなし）。P1 LC-17/LT-45 native Lifecycle TLS未実装、P2 LC-18複数DUT対象外。依存関係網羅監査・第三者ペネトレーション試験・配布元署名は未実施。

## 3. 正式版CI・配布仕様

| 項目 | 値 |
|---|---|
| Runtime | `0.4.0` |
| CI revision | `RELEASE_FINALIZATION` |
| CI work_package | `WS-07` |
| Receipt work_package / review_status | `WS07_FINAL` / `EXTERNAL_APPROVAL_REQUIRED` |
| Usage / archive_format | `TEST_ONLY` / `canonical-stored-v1` |
| 必須試験 | RC2 532 ID全保持 + 3新規 = 535 |
| OS matrix | Windows 3.11/3.13 各535 PASS、Ubuntu 3.11/3.13 各533 PASS/許可Junction 2 SKIP |
| 旧版 | 固定commit・manifestのv0.3.0、WS-05、RC2を実行する互換性ゲート |
| 上限 | Windows 1200秒、Linux 600秒、互換性300秒、CI job30分（維持） |
| Artifact | `x509lab-v0.4.0-validated-source` |

必須ID、個別合否、START/FINISH、正確な許可SKIP、実file symlink 10項目、旧版互換性、同一commit、Manifest、canonical ZIP全バイト比較を全て要求。旧版の開発・RC1/RC2・v0.3.0 FINALの証跡を流用しない。50受入対応表（49 P0、LT-45 P1）の構造・参照を維持。意味的なP0充足は設計・独立承認が必要。

ローカルではGit全履歴があるcheckoutなら以下を実行（実file symlink権限とOpenSSL CLI 3以上が必要）。

```powershell
python run_x509lab_v2.py --version
$evidence = Join-Path $env:TEMP ('x509-v040-final-' + [guid]::NewGuid().ToString('N'))
python scripts/run_integration_ci.py --require-real-symlinks --out-dir $evidence
if ($LASTEXITCODE -ne 0) { throw 'Final verification failed' }
```

Git履歴なしの場合、検証済み展開元の `--baseline-v030`、`--baseline-ws05`、`--baseline-rc2` を追加指定する。source_commitを省略するローカル証跡は公式matrix合格の代替にしない。CIでは `GITHUB_SHA` とcheckout HEADを照合する。

| 正規Release Assets | 内容 |
|---|---|
| `x509-provisioning-lab_v0.4.0_SOURCE.zip` | 正式版canonicalソースZIP |
| `x509-provisioning-lab_v0.4.0_SOURCE_RECEIPT.json` | ビルド情報 |
| `matrix-validation.json` | 全4環境の実ZIP/commit/品質証跡検証 |
| `SOURCE_COMMIT.txt` | 公開対象CIのcommit |
| `SHA256SUMS` | 上記4点の外部ハッシュ |

正式公開に使うのは承認済みmain CIの検証済み同一バイト。CIの期限付きArtifactと永続Release Assetsを区別。自動生成のSource code ZIP/tar.gzは正規ZIPではない。ソースに最終CI証跡を再挿入したりReceiptを承認済みに書き換えたりしない。

## 4. リリースゲート G04-7（外部承認）

| ID | 条件 |
|---|---|
| R07-01 | RC2ベースラインと実Artifact照合 |
| R07-02 | 正式版535必須ID・個別結果・実リンク・旧版3種 |
| R07-03 | 正式版4環境CIおよびmain/tagの同一commit・同一ZIP |
| R07-04 | 全P0対応、設計責任者承認、IA-RC2-01運用制約の受容、IA-RC2-02文書改善の確認 |
| R07-05 | 独立評価者が最終diffをレビュー、阻害事項解消と対象SHAの承認 |
| R07-06 | v0.3.0 G03 BC-01〜03完了、または責任者の明示例外承認 |
| R07-07 | 公開権限、MITライセンス、秘密材料、連絡経路の確認・公開責任者承認 |

ベースライン確認時点ではv0.3.0 Releaseの独自Assetsなし、PR #1の旧レビュー未Resolve、PR #2 Copilot COMMENTED（APPROVEDではない）。個別設計承認も未確認。旧版タグを書き換えない。CI合格を独立承認に代用しない。承認者・日時・対象commit・例外理由を外部に記録する。正式公開前に全条件を満たすこと。

## 5. GitHub公開順序

1. `release/v0.4.0-rc2` の固定SHAから `release/v0.4.0` を作成し、最終化patchを適用。git apply --check、差分確認、commit/push。新規CI全5 jobを確認。
2. `main` をbaseとするPRを作成。RC2の評価と正式化差分、全開発差分を外部独立レビューし、G03残件と設計責任者・公開責任者の承認を処理。CIと承認が揃ってからmerge。実main commitの全CIを改めて確認。
3. 承認済みmain CIから検証済みArtifactを取得し、外部ハッシュを照合、canonical検証し、commitを照合。実行例（全承認後のみ）：

```powershell
git switch main
git pull --ff-only origin main
$approved = (Get-Content 'PATH_TO_VALIDATED_SOURCE/SOURCE_COMMIT.txt' -Raw).Trim()
if ((git rev-parse HEAD).Trim() -ne $approved) { throw 'Wrong approved commit' }
if (git status --porcelain) { throw 'Working tree is not clean' }
git fetch origin --tags
if (git tag --list v0.4.0) { throw 'Existing release tag; do not move it' }
git tag -a v0.4.0 $approved -m 'v0.4.0 Certificate Lifecycle Lab'
if ($LASTEXITCODE -ne 0) { throw 'Tag creation failed' }
git push origin v0.4.0
```

4. タグCIも全5 jobの合格、同じ対象commit、main CIとcanonical ZIPの実バイト一致を確認。Release Draftを作成し、タグ `v0.4.0`、pre-release OFF、上記5 Assetsを添付。公開前に再取得・ハッシュ確認、Release Notes・CI・承認への参照を記載。承認済み成果物のみ公開。公開後も資材を再取得して一致を確認。
5. 既存タグの存在、対象SHA不一致、レビュー未承認、CI未合格、Asset不一致時は停止。旧版タグの強制更新、検証済みZIPの再生成置換、未承認の公開は禁止。

## 6. 次期開発

v0.5.0 TLS/mTLS Communication Labは別スコープ。既存のNormal/Fault/Lifecycle契約を維持し、実通信試験の要件を先に定義する。本版の承認・公開ゲートを代替しない。
