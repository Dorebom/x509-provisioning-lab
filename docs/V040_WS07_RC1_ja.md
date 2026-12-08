# v0.4.0 RC1 — Release & Independent Assessment

TEST ONLY / RELEASE_CANDIDATE。Runtime `0.4.0rc1` (PEP 440)。正式版 `v0.4.0` ではない。

## 1. ベースライン

- WS-06 FIX01 commit `288c647fd2d38430b8be2d3677a22bfe2ec7cbc2`、tree `ef7b0e856fdbc2580f6197d6115db258c92fff86`。
- [CI #48082122532](https://github.com/Dorebom/x509-provisioning-lab/actions/runs/48082122532): 全5ジョブPASS。Windows各501 PASS、Ubuntu各499 PASS/2 SKIP。旧版互換性・4環境実ZIP比較PASS。
- ベースラインsource SHA-256 `4ef323a15d82f090ec8b397885414632b99a4cf45d307d5f28c2c37f80978c29`。Artifact 16179320168 の外部ハッシュ、SOURCE_COMMIT、内側ZIP、Manifestを別途照合済み。
- Normal/Fault/Lifecycle DB Schema 2/1/5を維持。ランタイム変更はversionとReadiness stageのみ。正常PKI、Fault、Lifecycle操作エンジンと永続化契約を維持する。

## 2. WS-07の追加評価・修正

| ID | 評価対象 | 対応 |
|---|---|---|
| IA-01 | 個別試験完了と合格の区別 | FINISHにPASS/FAIL/ERROR/SKIP等を追加。全必須IDの結果とOS固有SKIPの正確なIDを照合。想定外失敗や結果欠落を拒否。 |
| IA-02 | CI成果物とコミットの対応 | 各jobがGITHUB_SHAとcheckout HEADの一致を確認。matrix gateで全jobの同一commitを要求し、SOURCE_COMMIT.txtをSHA256SUMSに含める。 |
| IA-03 | P0受入対応の維持 | 50ケースのID一意性、49 P0とLT-45 P1、試験ID参照を検査。LT-48は独立互換性ゲートを要求。 |
| IA-04 | リリースメタデータ | Runtime/pyproject/Readiness、ReceiptとCI revision、Artifact名を候補版として統一。 |
| IA-05 | 運用・セキュリティ境界 | README日英、SECURITY、Release Notes、公開手順を整備。既定OFF、模擬試験、実機未対応、秘密材料の扱いを明記。 |

追加回帰5件、累積506件。過去の501 IDを維持する。独立した評価観点による実装者の再評価であって、外部の独立審査者による承認ではない。試験証跡はCIの信頼境界に依存し、暗号学的な署名・不正なCI実行者への耐性を意味しない。

## 3. 機能と制約

- LC-01〜16、19〜21はWS-00のP0要求。`V040_WS06_ACCEPTANCE.json` に対応試験を記録。対応表の自動確認は要求意味の独立承認を代替しない。
- LC-17 / LT-45 Lifecycle連動native TLS はP1未実装。既存native TLS回帰とCA検証付きAPI HTTPSは維持。LC-18 複数DUT一括はP2対象外。実機への証明書適用、ハードウェア保護鍵、商用CA/Root更新は対象外。
- 外部CSRの適用時PoPは組込みSignerが必要。既定のサーバー／CLIは提供しない。シナリオのrenewはnew/reuseのみ。
- Fault 24プロファイルは独立機能として維持。異常証明書を正常世代として登録しない。
- 初期登録は明示的な模擬観測。UNKNOWNは実適用を保証しない。自動再発行・再適用なし。自動rollbackは既定OFF。ローカル管理者によるquiesced宣言は実際に全writerを止めてから使用する。
- SQLite DBは暗号化・改ざん防止ストレージではない。同一OSユーザーの悪意ある置換、分散原子性、実機の独立ストレージ・ネットワークを保証しない。
- 使用前にサービスを停止し、全DB・対応する成果物をバックアップする。Schema 1〜4のLifecycleから5への移行は既存実装を使用。ダウングレード保証なし。

## 4. CI実行と成果物

Full-history checkoutで、固定v0.3.0およびWS-05をgit archiveから抽出しManifestを検証する。Windows/Ubuntu × Python 3.11/3.13。Windows全506 PASS、Ubuntu504 PASS/Windows専用Junction 2 SKIP。全実file symlink検査、個別結果、全ID、旧版互換性、厳格ZIP検査を必須とする。Windows回帰1200秒、Linux600秒、互換性300秒、ジョブ30分を維持。

CI: `work_package=WS-07`, `revision=RELEASE_ASSESSMENT_RC1`。`source_commit`は実checkout SHA。全4環境の実ZIPを比較し、`x509lab-v0.4.0-rc1-validated-source` を生成する。

| ファイル | 用途 |
|---|---|
| `x509-provisioning-lab_v0.4.0_RC1_SOURCE.zip` | canonical-stored-v1の候補ソース |
| `x509-provisioning-lab_v0.4.0_RC1_SOURCE_RECEIPT.json` | 候補版メタデータ |
| `matrix-validation.json` | 全4環境の検証結果、source_commit |
| `SOURCE_COMMIT.txt` | 検証したコミット |
| `SHA256SUMS` | 上記4ファイルの外部ハッシュ |

個別job Artifactの`tests.txt`、`test-progress.txt`、`compatibility.txt`、`integration-ci.json`も外部保存する。CI artifactは期限付きなので正式公開時の永続Release Assetsと混同しない。

ローカル展開済み旧版を使う場合：

```powershell
python scripts/run_integration_ci.py --require-real-symlinks --out-dir C:\Temp\x509-rc1 --baseline-v030 C:\Temp\v030\x509-provisioning-lab --baseline-ws05 C:\Temp\ws05\x509-provisioning-lab
```

ローカル検証にGit履歴がない場合、commitの証明を自作しない。`--source-commit`省略時はsource_commit=nullであり、正式なmatrix gateに流用不可。GitHub CIは実SHAを引数で指定する。

## 5. リリースゲート G04-7

| ID | 条件 |
|---|---|
| R07-01 | WS-06 FIX01の固定ベースラインと配布証跡一致 |
| R07-02 | RC1機能回帰、全506必須ID、結果、許可SKIP、実リンク、実旧版評価 |
| R07-03 | 4環境のRC1 CI・同一commit・同一ZIP・Manifest・receipt |
| R07-04 | WS-00全P0受入対応と設計責任者承認、P1/P2非対象の明記 |
| R07-05 | 独立コードレビュー、全P0/リリース阻害事項解消、外部Assessment承認 |
| R07-06 | v0.3.0 G03残件（正規Assets、旧レビューResolve、承認記録）の完了または責任者による明示的な例外承認 |
| R07-07 | 公開権限、MITライセンス、秘密材料・連絡経路の独立確認 |

ベースライン確認時、v0.3.0は公開済みだが独自Release Assetsなし、PR #1の旧レビュー未Resolve、外部承認未確認。これらをPASSに書き換えない。WS-00設計判断も個別承認未確認。担当者が外部の承認記録を残すこと。候補版作成は可能だがG04完全クローズ・正式公開はHOLD。

## 6. GitHubでの公開順序

1. `dev/v040-ws06` の上に `release/v0.4.0-rc1` を作成し、RC1パッチを適用する。全5ジョブの合格と上記の証跡を確認する。
2. RC1をレビューし、指摘があれば修正後に全ゲート再実行。必要ならRC2を作成。PRはmainに対する全開発差分を含む。独立レビューを実施する。
3. RC1を公開する場合は上記承認後に `v0.4.0-rc1` を検証済みcommitに付与し、pre-releaseとして検証済みcanonical ZIPと外部証跡を添付する（自動生成ZIPではない）。
4. 正式版の作業では `0.4.0`、正式配布名、FINAL専用metadata/gateへ変更しManifest再生成。正式版commitのCIと独立承認、mainマージ後CIを確認する。RC1の合格だけでは正式版の合格としない。
5. 承認されたmainのcommitをタグ `v0.4.0` に固定し、同commitのCI ArtifactのZIP、Receipt、matrix-validation、SOURCE_COMMIT、SHA256SUMSを正式Release Assetsへ添付。タグの強制更新や検証済みZIPの再生成置換を禁止する。

正式版・候補版の承認はソースZIPの自己宣言でなく外部証跡に記録する。CIの完了を独立承認と混同しない。
