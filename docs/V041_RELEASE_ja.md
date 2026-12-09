# v0.4.1 — Release Quality & Initialization Concurrency Fix

TEST ONLY / EXTERNAL_APPROVAL_REQUIRED。v0.4.0タグは変更しない。

## 基準・指摘

- Base: v0.4.0 main/tag commit `9fad991adef4dd80e30a285f246eab287fab354a`、tree `2affff4a1fe000949bfeba55c94bb353df771fcc`。
- Main CI: #48206414276、tag CI: #48211554509。いずれも全5 job合格。公開未承認。
- CR-01: [PR #3 CI diagnostics](https://github.com/Dorebom/x509-provisioning-lab/pull/3#discussion_r4850431551)。失敗・エラーの後のSKIPがFINISH結果を上書きする。
- CR-02: [PR #3 Lifecycle initialization](https://github.com/Dorebom/x509-provisioning-lab/pull/3#discussion_r4850431599)。最初のprocessがmkdirしてDB作成する前に第2processが初期化を試み、恒久的にLC_NOT_READYとなる。

## 変更契約

### CR-01
`TimedResult` はコールバックで観測された結果の優先順位 ERROR > FAIL > UNEXPECTED_SUCCESS > EXPECTED_FAILURE > SKIP > PASS の最大を保持する。コールバックがない場合はERROR。サブテストSKIPをPASSには昇格させない。unittest全体の終了コード、許可SKIP集合、全ID、開始/終了、個別合否の既存ゲートを維持する。クラス/モジュールのfixture異常時はテスト数/終了コードも検証する。例外本文や秘密をprogressには追加しない。

### CR-02
`artifacts/lifecycle-repository.init.lock` を永続的な空の通常ファイルとして使用する。排他生成または既存ファイルを開き、パスとfdの属性・同一性を検査し、OS排他（POSIX `flock` / Windows `msvcrt.locking`）を獲得してから、Lifecycle repo mkdir・DB作成・移行・起動時整合性検査を行う。ロックは通常終了時に明示解除し、process強制終了時はOSが解放する。ロックファイルを自動削除しない。ロック競合待機上限は60秒（個々のSQLite接続のbusy timeoutは従来30秒）。これは起動全体の最大所要時間ではない。ロックファイルのリンク、reparse、hardlink、非通常/非空、I/O異常を拒否する。全ての参加processは同じローカルファイルシステム上の同一repoを使用する。

| 異常終了点 | 再開 |
|---|---|
| ロック取得後・mkdir前 | まだrepositoryが存在しないため次processが新規作成可能 |
| mkdir後・DB生成前 | 既存不完全repoとしてLC_NOT_READY。自動再作成なし |
| DB生成後・schema commit前 | SQLite rollback後も未完成schemaとして拒否。自動再作成なし |
| 正常なDB完成後 | 後続processが既存DBを検証し利用 |
| ロック待機上限超過 | LC_NOT_READY。調査後にプロセス再起動 |

ロックはNormal/Faultのtransactionと独立。通常のLifecycle操作の排他は従来のSQLite transactionを維持する。ロックは初期化/移行/startup検査だけを直列化するもので、Gatewayの自動復帰・バックグラウンド修復は追加しない。旧版と混在した初期化、ネットワークFS、悪意ある同一OSユーザーによる検査直後の置換、Normal/Fault自身の初回生成競合、repository全体消失の識別は対象外。ロックファイルは成功markerではない。

## 更新・互換性

全旧版processを停止し、repo全体をオフラインバックアップしてからv0.4.1へ更新する。Normal/Fault/Lifecycle DB Schema 2/1/5、REST/CLI、Readiness stage WS07、24 Fault profiles、RC2の安全性と運用境界は維持する。v0.4.0から新規DB移行は不要。旧版downgradeは保証しない。既存lock予約名と衝突するファイル/ディレクトリがあれば、起動を停止し内容を確認する。実行中のlock削除は禁止。

## 品質ゲート

- Runtime 0.4.1、receipt `WS07_V041_FIX` / `EXTERNAL_APPROVAL_REQUIRED` / `TEST_ONLY`。
- CI revision `RELEASE_QUALITY_INIT_FIX`。535個のv0.4.0必須ID保持 + 20追加 = 555。既存許可SKIPはLinuxでWindows Junction 2件のみ。
- 11実Symlink確認。Windows全回帰1200秒、Linux600秒、ジョブ30分は従来どおり。旧版互換性300秒、v0.3.0 / WS-05 / RC2 / v0.4.0の固定commit・Manifest・実旧版process評価が全4環境必須。
- `x509lab-v0.4.1-validated-source` の5点を承認済みmain CIから取得し、tag CIとcanonical ZIP全バイト一致を確認。以前のCIは新ビルドの証跡にならない。

## 正式公開

1. v0.4.0の固定commitから `release/v0.4.1` を作成、patchを適用、tree検証、commit/push。全5 job PASS後にPRを作成。旧PR #3の2件の指摘を新PRの証跡に紐づける。
2. 独立レビュー、RC1/RC2の安全性修正保持、設計責任者の運用境界承認、旧G03管理残件の解消または責任者の明示的な例外承認、ライセンス・秘密材料・公開承認を記録。承認なしにマージ/タグを進めない。実装者の自己評価は独立承認ではない。
3. mainマージ後にmain CI全5 job、tree一致。新しい注釈付き `v0.4.1` タグのみ作成、tag CI全5 job、main/tagの同一commitとZIP一致を確認。`v0.4.0` タグは移動・再作成しない。
4. mainの検証済み5 Assets（SOURCE.zip、SOURCE_RECEIPT.json、matrix-validation.json、SOURCE_COMMIT.txt、SHA256SUMS）をDraft Releaseへ添付し、再取得して全ハッシュ確認後に承認済みのものを公開する。Receiptの承認表記を事後に書き換えない。

既存の [v0.4.0公開ガイド](V040_FINAL_RELEASE_ja.md) の原則・独立承認・G03管理は継続。v0.4.0が既にタグ付与済みでも、Release公開済みを意味しない。
