# v0.2.1 — Reliability & Validation Hardening

## 目的と基準

v0.2.0の独立Assessmentで検出したAS-01～AS-10を対象とする保守リリース。通常発行APIの信頼性を高め、v0.3.0のFault Injection開発基盤を整える。新規の異常証明書生成機能は含めない。変更元は `x509-provisioning-lab_v0.2.0_PUBLIC.zip`（SHA-256: `2ae7aef80b93e0b0c7bc9f9e9616fbf2e1c04f1cb074e6bdccf417ac89e87786`）。独立Assessment ZIPのSHA-256は `90d7bcb91ca8dcb038bc222b0af162b4b33dd853243dbb3afab5c0bcd9b7180f`。元の独立テスト18件を再利用し、A13のみ新しいreadiness契約に合わせて改訂した（テスト実行基盤も調整）。

## 修正仕様

| ID | 修正 | 実装箇所 | 検証 |
|---|---|---|---|
| AS-01 | 冪等再送前に対象と固定世代の上位CAファイルの存在・SHA-256・manifestを照合。破損時に成功を再生しない。 | v2/store.py | A08,H01–03 |
| AS-02 | 公開入力のSubject正規化と保存済みDN属性の厳密な保持を分離。CSR更新時に新CSRとの値一致を確認。 | v2/models.py, service.py, pki.py | A09,H04,upgrade |
| AS-03 | include_private_key/check_key/time_untrustedをStrictBoolに変更。文字列・数値・nullを拒否。 | v2/models.py | A10,H05 |
| AS-04 | legacy CLIのv2-repository/exports配下を予約。相対・絶対・大小文字を検査。 | cli.py | A16,H10 |
| AS-05 | 発行・更新・検証の日時入力を共通のISO書式で厳格検査。 | v2/models.py | A11,H06 |
| AS-06 | UTC変換範囲外・無効オフセットを入力段階で拒否。 | v2/models.py | A12,H06 |
| AS-07 | 管理者/スコープ付きトークンの設定と認証に同じ32–4096文字制約。 | v2/api.py | A14,H07 |
| AS-08 | /healthを生存確認として維持し、/readyを新設。DB・全成果物照合。 | v2/api.py, store.py | A13,H08 |
| AS-09 | Export manifestにLeafと固定世代のIssuer/Rootの失効情報・取得日時・検証有無を記録。 | v2/service.py | A15,H09 |
| AS-10 | lstatのWindows reparse属性でリンクを拒否。Python 3.11でもPath.is_junction不要。 | paths.py, core.py, cli.py, v2/store.py, package_source.py | H11,H12（Windows専用） |

### AS-01: 冪等性と現在状態の分離

正常再送は従来と同じ結果を返す。対象または上位CAのファイル欠損・改変は ARTIFACT_CORRUPT などで拒否し、再発行・上書き・余分な世代追加を行わない。DBから対象行が欠けている場合も再送を失敗させる。期限切れ・失効はデータ破損ではないため、ファイルが正常なら元の発行結果を再生する。最新状態はGET/verifyで確認する。

```mermaid
flowchart TD
 A[Mutation + Idempotency-Key] --> B{Cached response?}
 B -->|No| C[Normal transactional operation]
 B -->|Yes| D{Request hash matches?}
 D -->|No| E[409 conflict]
 D -->|Yes| F[Check target and pinned CA artifacts]
 F -->|Invalid| G[Fail closed; no regeneration]
 F -->|Valid| H[Replay original response]
```

### AS-02: CSR Subject

公開APIの入力Subjectのトリム処理は従来通り。外部CSRから受け付けた署名済み属性値は厳密に保存する。更新時は `ExactSubject` を内部で使用し、署名済みCSRとの照合に使用する。公開APIのモデル検証を迂回する入力経路は追加しない。CSRのRDN順序に対する既存の比較方針は維持する。実際のv0.2.0で作ったSQLiteリポジトリを用いた互換性確認を `scripts/check_upgrade.py` で再現できる。

### AS-03/05/06/07: 入力契約

- JSON booleanはtrue/falseのみ。CLI JSONファイルでも同じ契約。
- 日時は `YYYY-MM-DDTHH:MM:SS[.ffffff]Z` または `YYYY-MM-DDTHH:MM:SS[.ffffff]±HH:MM`。秒必須、TとZは大文字、UTCオフセット必須、範囲チェックあり。不正入力はAPI 422またはCLI FAIL。暗黙のUNIX時刻変換は廃止。既存の正常なオフセット付き入力のシリアライズを維持。
- APIトークンは32～4096文字、ASCII 33～126（空白なし）。従来の64文字トークンはそのまま使用可能。

### AS-04/10: 保存領域

legacy CLIは `artifacts/v2-repository` と `artifacts/exports` および子孫を指定できない。大小文字を区別しない予約名とする。シンボリックリンクとWindows reparse pointは拒否する（junction以外も保守的に拒否）。同期フォルダ等でreparse pointを持つ場合は、通常のローカルディレクトリに配置する。悪意ある同一OSユーザーやTOCTOU攻撃に対する完全な隔離ではない。

### AS-08: API稼働判定

| GET | 正常 | 異常 | 意味 |
|---|---|---|---|
| /api/v1/health | 200 OK | プロセス到達不能など | APIの生存確認 |
| /api/v1/ready | 200 OK | 503 NOT_READY | DBスキーマ、SQLite quick_check/foreign_key_check、ディレクトリとDBの対応、各ファイルのSHA-256、manifestの確認 |

起動時にも同じ整合性検査を行う。全成果物の読み取りが発生し、保管容量に応じた負荷があるため、readyを高頻度の監視には使用しない。証明書の期限・失効・実機接続状態はreadiness判定の対象外。欠損・孤立データの自動削除や修復はしない。異常時はサーバを停止してバックアップと証跡を保全し、内容を確認する。

### AS-09: エクスポート時の失効情報

既存の `status: ISSUED` は発行時状態を表す。追加された `revoked_at`、`revocation_reason` と `export_state` によって取得時状態を示す。`export_state`には `at`, `leaf_revoked_at`, `issuer_revoked_at`, `root_revoked_at`, `issuer_revocation_reason`, `chain_validation_performed: false` を含む。正常・異常の比較試験に必要なため、失効済み証明書の取得自体は禁止しない。保存済みmanifestは書き換えない。検証結果が必要な場合はverifyを使用する。

## 更新手順（Windows）

1. v0.2.0 APIサーバとすべてのCLI処理を停止する。
2. 旧ソース・ローカル `artifacts/` をアクセス制限された場所にバックアップする。秘密鍵を含むため公開・Git登録・通常の配布ZIPへの同梱は禁止。
3. v0.2.1配布ZIPを**新しいディレクトリ**に展開し、依存インストールと `python run_tests.py` を実行する。
4. 既存のv2リポジトリを引き継ぐ場合、停止状態の正常な `artifacts/v2-repository` ディレクトリを丸ごと新環境の同じ位置へコピーする。既存の通常legacyラボも必要に応じて引き継ぐ。DB schema=2のままで変換不要。予約名と衝突する旧legacyラボは自動削除せず、バックアップの上、予約名以外の別ディレクトリへの移設を個別検証する（過去のreceipt等のパス情報は残る可能性がある）。
5. 従来と同じパスフレーズ・トークンを設定し、サーバを起動。`/health`, `/ready`, 既存セットGET/verify、外部CSR更新を確認する。
6. 問題発生時は旧版のバックアップに戻す。新旧サーバで同じリポジトリを同時に使用しない。

## 互換性と制約

API基本パス、論理ID、DB schema 2、暗号プロファイル、CA世代固定、証明書形式、発行済みデータの不変性を維持。正常なv0.2.0データを新実装で開く試験を実施した。非正規の日時書式や暗黙boolean変換に依存した呼び出しは意図的に拒否する。異常証明書生成、実通信上のCRL/OCSP、デバイス自動更新、TLS peer simulatorは今回の対象外。

Windowsの実junction試験とWindows/Python 3.11・3.13 CI実行は今回のLinux環境では確認できない。Windows CIに実junctionテストを組み込んだ。次期v0.3.0への正式移行は、独立再Assessmentおよび対象環境での確認を経て判断する。
