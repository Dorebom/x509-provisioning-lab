# v0.3.0 — Final Release / Release Finalization & Documentation

## 1. ベースラインと目的

- RC2 commit: `3a198bfd9d328f3a1bd4d8005cfad5ab6d4c4eab`。
- RC2 CI: [Run 47657386526](https://github.com/Dorebom/x509-provisioning-lab/actions/runs/47657386526)（2026-12-06）。Windows各283 PASS、Ubuntu各281 PASS／Windows固有2 SKIP。再現性ジョブもPASS。
- RC2 source SHA-256: `2991478a492a79363ce8118b0da6d728373e4cffa917e5a23749fb13b014afa9`。
- [RC1 review](https://github.com/Dorebom/x509-provisioning-lab/pull/1#discussion_r4816867194) のZIPメンバー外バイト検証漏れはRC2で修正済み。レビュー指摘のResolveと独立した最終承認は別ゲートとする。
- 本工程では英日README、利用ガイド、公開手順、配布名・Receipt・Manifestと最終CIの整合性を整える。ランタイム0.3.0、generator ID、API/CLI、正常DB Schema 2、Fault DB Schema 1、24プロファイルはRC2のまま。

## 2. 正式版形式の成果物

| ファイル | 役割 |
|---|---|
| `x509-provisioning-lab_v0.3.0_SOURCE.zip` | canonical-stored-v1 のソース配布ZIP（候補サフィックスなし） |
| `x509-provisioning-lab_v0.3.0_SOURCE_RECEIPT.json` | ビルド識別、SHA-256、Manifest、サイズ、用途 |
| `matrix-validation.json` | 4環境のCI証跡照合・ZIP実バイト照合結果 |
| `SHA256SUMS` | ZIP、Receipt、matrix-validationの外部ハッシュリスト |
| `SOURCE_COMMIT.txt` | 対象CIのGit commit SHA |

Receiptは `work_package=WS06_FINAL`、`review_status=EXTERNAL_APPROVAL_REQUIRED`、`usage=TEST_ONLY` を持つ。これは最終形式のビルドであり、承認済みであるとの自己宣言ではない。最終承認はGitHubのレビュー・対象commit CI・外部証跡に記録し、承認後にZIPやReceiptを書き換えない。GitHub自動生成のSource code (zip/tar.gz) は正規配布ZIPと異なる。

## 3. 最終品質ゲート（G03）

| ID | 必須条件 |
|---|---|
| FNL-01 | RC2実装・過去の互換性証跡保持。ランタイム28ファイル変更なし |
| FNL-02 | README英日・旧CLI・SECURITY・Release Notes・公開手順が現行0.3.0を説明 |
| FNL-03 | `--canonical` でZIP全バイト検証、Manifestと秘密材料検査を維持 |
| FNL-04 | 最終版4環境CI、285件以上、Windows skipなし、Ubuntuは指定Junction 2件のみ、実file symlink必須 |
| FNL-05 | `revision=FINAL` と最終Receipt、各jobの実ZIPとReceiptの一致、全4 ZIPの直接バイト比較、checkoutのManifestハッシュ照合 |
| FNL-06 | RC1レビューの対応確認・Resolve、独立Assessmentの承認、公開権限・秘密情報・ライセンス・連絡経路の確認 |
| FNL-07 | 承認済みmain commitに限定したCI結果、タグ、外部SHA-256、公開用成果物の紐付け |

RC2 CIの合格はベースライン証跡であり、FNL-04/05の代用にはならない。最終版CIの `reproducible-release` は各jobがアップロードした実ファイルを検証し、全ゲート成功時だけ `x509lab-v0.3.0-validated-source` をアップロードする。独立承認はCIで自動生成しない。公開前に独立レビューおよびmainの同一commit CIが必要。

## 4. ローカル確認（Windows）

```powershell
py -3.13 -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -r requirements.txt
& $py run_x509lab_v2.py --version
$env:Path = 'C:\Program Files\Git\usr\bin;' + $env:Path
$evidence = Join-Path $env:TEMP ('x509-final-' + [guid]::NewGuid().ToString('N'))
& $py scripts/run_integration_ci.py --require-real-symlinks --out-dir $evidence
if ($LASTEXITCODE -ne 0) { throw 'Final verification failed' }
Get-Content (Join-Path $evidence 'integration-ci.json') -Encoding UTF8
Get-FileHash (Join-Path $evidence 'x509-provisioning-lab_v0.3.0_SOURCE.zip') -Algorithm SHA256
```

厳格試験は実ファイルSymlink権限、Git、OpenSSL CLI 3以上が必要。既存サーバ停止・バックアップ後に新規展開先へ移行する。ダウングレードは未保証。疑似失効・信頼アンカー・KUなどのnative TLS判定はポリシー依存。実DUT自動適用・更新復旧は対象外。

## 5. GitHub公開手順

1. RC2のPRを作成してレビューし、修正証拠とともに旧指摘を処理。RC2からの最終版変更をPRで独立レビューする（同一PRで最終差分まで評価してもよい）。
2. 最終版PRのCIを確認して `main` へマージし、マージcommitのCI全5ジョブが成功することを確認。CI artifact `x509lab-v0.3.0-validated-source` を取得し、外部証跡として保管する。
3. 公開対象commitと `SOURCE_COMMIT.txt` を照合。ZIPのSHA-256、Receipt、matrix-validation、`--canonical` を照合し、独立評価・公開権限・秘密材料・セキュリティ連絡先の確認を終える。合格した同じバイト列を使用し、ZIPを再生成して置き換えない。
4. 以下は全ゲート承認後に限り実行する例。`$approved` は承認済みCIの実際のSHA（`SOURCE_COMMIT.txt`）であり、ローカルmainのHEADと一致する必要がある。

```powershell
git switch main
git pull --ff-only origin main
$approved = (Get-Content 'PATH_TO_VALIDATED_SOURCE/SOURCE_COMMIT.txt' -Raw).Trim()
if ((git rev-parse HEAD).Trim() -ne $approved) { throw 'Wrong approved commit' }
if (git status --porcelain) { throw 'Working tree is not clean' }
git tag -a v0.3.0 $approved -m 'v0.3.0 Certificate Fault Injection Lab'
if ($LASTEXITCODE -ne 0) { throw 'Tag creation failed' }
git push origin v0.3.0
```

5. [GitHub Release作成画面](https://github.com/Dorebom/x509-provisioning-lab/releases/new)で既存タグ `v0.3.0` を指定し、正式版ZIP、Receipt、matrix-validation、SHA256SUMS、SOURCE_COMMITを添付する。説明に [Release Notes](../RELEASE_NOTES.md) の先頭節とCI・独立承認への参照を掲載。pre-releaseは選択しない。最初はDraftとして確認し、承認後に公開する。

タグが既に存在する、commitが一致しない、CI・レビューが未完了、またはハッシュ不一致の場合は公開を停止する。既存タグの強制更新や証跡の書き換えは禁止。最終CI証跡の自己参照を防ぐため、外部証跡をソースZIPに追加しない。

## 6. 次期版への引継ぎ

G03完了後、v0.4.0 Certificate Lifecycle Labの要求・設計を確定する。更新候補と実適用世代の分離、独立したLeaf／中間CA更新、再試行、復旧、ロールバック、疑似時刻は別開発スコープ。v0.3.0の試験用発行・異常生成を再利用し、既存契約を維持する。
