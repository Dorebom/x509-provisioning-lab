# X.509 Provisioning Lab — 日本語ガイド

> **現在は開発版 0.5.0.dev3 / WS-01-FIX01-CI01 Recovery Capacity & SQLite Sidecar Race Fix**。実TLS・mTLS通信は未実装。下記のv0.4.1説明は互換機能・履歴。新機能は [CI01ガイド](docs/V050_WS01_FIX01_CI01_ja.md)・[FIX01ガイド](docs/V050_WS01_FIX01_ja.md)・[WS-01ガイド](docs/V050_WS01_ja.md)・[承認記録](docs/V050_WS00_APPROVAL.json)参照。GitHub CIとChatGPT技術レビュー・責任者承認が必要。

[English](README.md) · [リリースノート](RELEASE_NOTES.md) · [セキュリティ](SECURITY.md) · [Releases](https://github.com/Dorebom/x509-provisioning-lab/releases)

**Version 0.5.0.dev3 — WS-01-FIX01-CI01 Recovery Capacity & SQLite Sidecar Race Fix**。ローカルの開発・結合試験用に、Root CA／中間CA、DUT・Peerの証明書発行・更新、24種類の異常証明書生成・検査を行うPythonツールです。REST API、Swagger UI、CLIから操作できます。

> **試験専用（TEST ONLY）**。本番CAや一般的なRFC 5280完全検証器、実機の自動更新・復旧制御器ではありません。ラボCAをシステム信頼ストアへ登録せず、実運用の鍵や証明書を持ち込まず、インターネットに公開しないでください。異常生成とLifecycleは既定で無効です。

> **正式版形式・外部承認必須**：0.4.1はv0.4.0の安全性修正を維持し、CI個別結果の誤記録とLifecycle並行初期化競合を修正します。ReceiptやCI合格は公開承認ではありません。[v0.4.1公開ガイド](docs/V041_RELEASE_ja.md)・[Lifecycle操作ガイド](docs/V040_WS05_ja.md)。

## v0.4.0からの更新

すべての旧版プロセスを停止し、リポジトリ全体をオフラインでバックアップした後、ローカルファイルシステム上でv0.4.1のみを起動してください。DBのスキーマ移行は不要です。Lifecycle有効化時に空の予約ファイル `artifacts/lifecycle-repository.init.lock` を生成します。複数プロセスの初期化・移行・起動時検査をOSロックで直列化するためのファイルであり、使用中に削除・置換しないでください。ロック待機上限は60秒です。異常が継続する場合は調査後に再起動し、既存の不完全なDBを作り直さないでください。旧版との同時初期化、ネットワークファイルシステム、Normal/Fault自身の初期化競合対策は対象外です。

## 主な機能

| 機能 | 内容 |
|---|---|
| 正常PKI | 共通Root／複数中間CA、直接発行、P-256、外部CSR、client/server/dual、URI/DNS/IP SAN、秒単位の期限設定 |
| 発行・世代管理 | DUT／Peerの独立発行・更新、同一鍵／鍵更新、固定世代参照、任意時刻検証、疑似失効 |
| 異常生成 | 24プロファイル、Scenario／Run、固定正常スナップショット、独立Inspector、REST 12操作・CLI 11コマンド |
| 出力・認可 | DUT／Peer別ZIP、Leaf秘密鍵の独立認可と監査、スコープ付きトークン、DB分離 |
| Lifecycle（模擬試験） | 期限監視・疑似時計、固定世代更新、模擬適用・復旧・切戻し、鍵所有証明、シナリオ実行・レポート |
| 配布品質 | 再現可能なソースZIP、SHA-256 Manifest、全バイト厳格検証、4環境CI |

## インストール・起動

新規checkoutまたは承認済み正式版（または公開前の検証済みビルドと明示したもの）の `x509-provisioning-lab_v0.5.0_WS01_FIX01_CI01_SOURCE.zip` を使用します。GitHubが自動生成するSource code ZIPとは異なります。Python 3.11以上、厳格な全試験にはGit・OpenSSL CLI 3以上が必要です。CI対象はWindows／Ubuntu × Python 3.11／3.13です。

Windows PowerShellでリポジトリ直下から実行します。

```powershell
py -3.13 -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -r requirements.txt
& $py run_x509lab_v2.py --version
& $py run_tests.py
```

バージョンは `0.5.0.dev3` です。Linuxでは `.venv/bin/python` を使用できます（[英語README](README.md)参照）。

### 正常発行

[正常系クイックスタート](docs/V2_QUICKSTART_ja.md)に従い、試験用パスフレーズとAPIトークンを設定してから `& $py run_server.py` を実行します。既定は `127.0.0.1:8000` です。

- `http://127.0.0.1:8000/docs` — Swagger UI（標準資材はCDNから取得）
- `/openapi.json` — OpenAPI JSON
- `/api/v1/health` — 生存確認・バージョン
- `/api/v1/ready` — DB・成果物のReadiness

業務APIはBearer認証が必要です。正常なDUT／Peerを発行し、証明書セットの取得・更新・検証を行えます。[正常系API契約](docs/V2_API.md)を参照してください。

### 異常証明書を生成

正常なDUT／Peerセットを準備し、サーバ用PowerShellで明示的に有効化します（既存の秘密情報を設定済みとします）。

```powershell
$env:X509LAB_ENABLE_FAULTS = '1'
& $py run_server.py
```

認証済み `GET /api/v1/fault-catalog` でカタログを取得できます。[異常系操作ガイド](docs/V030_WS04_ja.md)の例に従ってScenarioを作成し、Run、検査、side別出力を行います。秘密鍵付き出力には独立した許可が必要です。異常生成が不要な場合は有効化せずに起動してください。

`FIXTURE_READY`／`INTENDED_FAULT_CONFIRMED` は異常fixtureの準備・検査成功であり、実機DUT試験の合格ではありません。KU、Root期限、疑似失効などのTLS拒否結果は相手の検証ポリシーに依存します。実機の自動更新・適用・ロールバック、実ネットワーク／RTC障害、汎用TLS相手シミュレータ、専用Web GUIは未実装です。Lifecycleは明示的な模擬ステップを提供します。

### Certificate Lifecycle Lab（明示有効化）

サーバまたはローカルCLIの環境に `X509LAB_ENABLE_LIFECYCLE=1` を設定します。RESTでは独立したLifecycle認可（`lifecycle_access`）を使用し、中間CA変更・復旧発行は管理者限定です。変更操作には `Idempotency-Key` が必要です。RESTの基点は `/api/v1/lifecycle/labs/{lab}`、CLIは `python run_x509lab_v2.py lifecycle --help` です。既存の試験用証明書で中間CAと模擬DUTを明示登録し、Scenarioを作成してRunを1ステップずつ進めます。期待した失敗・未実行・不一致・中断をレポートで区別します。任意スクリプト・外部URL・認証情報をRecipeに含めることはできません。外部CSRは直接更新で利用可能ですが、適用時は信頼済み組込みSignerが必要です（既定ランチャーでは供給しません）。[Lifecycle API・Scenario操作ガイド](docs/V040_WS05_ja.md)を参照してください。

### 状態表示・シナリオの運用条件（必読）

- `GET /api/v1/lifecycle/labs/{lab}/targets/{kind}/{logical}/device` の `health` は最後に保存された観測状態です。共有鍵が漏洩した後も `CONFIRMED` が残り得ます。現在の安全性は新規の対象Status取得（`GET .../targets/{kind}/{logical}` またはCLI `lifecycle status`）の `effective_health` で評価してください。いずれも実機の鍵所有や観測時点以降の安全を保証しません。
- 専用の使い捨て試験Labを使用し、Runの開始前から終了まで同一Labに対する他のwriter（別API／CLI、発行・失効・CA選択・時計変更など）を停止してください。これは運用上の必須条件であり分散ロックによる強制ではありません。Normal DBの最終観測とLifecycle DBのレポート保存は別トランザクションです。最終観測直後の外部Normal変更が最終Stepでも履歴PASSに残る場合があります。後続操作では変更を検出して停止します。新規Statusで現在の安全性を確認し、差異がある場合は明示的に再照合してから新たなRunを開始してください。
- Run/Stepの `PASS` は観測境界で期待結果と一致したこと（意図した異常を含む）を意味し、証明書適用成功・現在安全・実機試験合格を意味しません。過去Receiptの冪等再送も同様です。

## 配布ZIPの確認・作成

信頼できる公開元のSHA-256と取得したZIPを比較してから展開します。信頼済みcheckoutのスクリプトで検証・作成できます。

```powershell
& $py scripts/verify_archive.py PATH_TO_ZIP --canonical
& $py scripts/package_source.py --out-dir ../release-output
```

`--canonical` では検証済みメンバーから正規ZIPを再構築し、入力の全バイトと比較します。Receiptはビルド情報であり、独立承認の証明ではありません。正式公開は対象commitの4環境CI、再現性ジョブ、独立評価、責任者承認およびタグCIを経て実施します。[v0.4.1公開ガイド](docs/V041_RELEASE_ja.md)参照。v0.4.0の証跡は新ビルドの代替になりません。

## ドキュメント

| 資料 | 内容 |
|---|---|
| [正常系クイックスタート](docs/V2_QUICKSTART_ja.md) | Lab構築、DUT／Peer発行、更新 |
| [正常API契約](docs/V2_API.md)／[設計](docs/V2_DESIGN.md) | API・CLI・DB・認可 |
| [異常系API／CLI](docs/V030_WS04_ja.md) | 24プロファイルの生成・検査・出力 |
| [結合試験報告](docs/V030_WS05_ja.md) | ネイティブTLS、互換性、試験範囲 |
| [RC2修正記録](docs/V030_WS06_RC2_ja.md) | ZIP厳格検証・回帰試験 |
| [v0.4.1公開手順](docs/V041_RELEASE_ja.md) | レビュー修正、初期化排他、公開条件 |
| [v0.4.0正式版公開手順](docs/V040_FINAL_RELEASE_ja.md) | 正式版形式、CI、証跡、独立レビュー |
| [Lifecycle操作ガイド](docs/V040_WS05_ja.md) | 登録、更新、切戻し、シナリオ実行 |
| [v0.3.0正式版公開手順（履歴）](docs/V030_FINAL_RELEASE_ja.md) | 旧版公開ゲート |
| [旧CLI操作](docs/LEGACY_QUICKSTART_ja.md) | v0.1互換の直接発行 |

旧版から移行する場合はサーバ停止後、DBと対応する成果物をまとめて安全な場所へバックアップしてください。正常DB Schema 2／Fault DB Schema 1は維持し、Lifecycle DB Schema 1/2/3/4のみ5へ移行します。ダウングレードは保証しません。[既存版からの移行注意](docs/V022_NORMAL_PROFILE_ja.md)も参照してください。

旧工程の記録は[リリースノート](RELEASE_NOTES.md)と `docs/` に保存しています。過去の報告に記載された版番号やHOLD判定は当時の状態です。生成された `artifacts/`、秘密鍵、トークン、DBはGitへ登録しないでください。

[MIT License](LICENSE) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)
