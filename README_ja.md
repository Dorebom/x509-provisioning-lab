# X.509 Provisioning Lab — 日本語ガイド

[English](README.md) · [リリースノート](RELEASE_NOTES.md) · [セキュリティ](SECURITY.md) · [Releases](https://github.com/Dorebom/x509-provisioning-lab/releases)

**Version 0.4.0.dev4 — Certificate Lifecycle Lab / WS-04**。ローカルの開発・結合試験用に、Root CA／中間CA、DUT・Peerの証明書発行・更新、24種類の異常証明書生成・検査を行うPythonツールです。REST API、Swagger UI、CLIから操作できます。

> **試験専用（TEST ONLY）**。本番CAや一般的なRFC 5280完全検証器、実機の自動更新・復旧制御器ではありません。ラボCAをシステム信頼ストアへ登録せず、実運用の鍵や証明書を持ち込まず、インターネットに公開しないでください。異常生成は既定で無効です。

> 開発ビルド：WS-04 FIX01でCIのタイムアウトと試験診断を改善（ランタイム変更なし）。WS-04は永続化された模擬Leaf適用、fresh PoP、fencing、結果照合、条件付きrollback、障害注入を追加。信頼済み内部Python契約に限定し、HTTP/CLIはreadinessのみ。実機への適用・公開Lifecycle操作APIは未実装。[WS-04詳細](docs/V040_WS04_ja.md)。

## 主な機能

| 機能 | 内容 |
|---|---|
| 正常PKI | 共通Root／複数中間CA、直接発行、P-256、外部CSR、client/server/dual、URI/DNS/IP SAN、秒単位の期限設定 |
| 発行・世代管理 | DUT／Peerの独立発行・更新、同一鍵／鍵更新、固定世代参照、任意時刻検証、疑似失効 |
| 異常生成 | 24プロファイル、Scenario／Run、固定正常スナップショット、独立Inspector、REST 12操作・CLI 11コマンド |
| 出力・認可 | DUT／Peer別ZIP、Leaf秘密鍵の独立認可と監査、スコープ付きトークン、DB分離 |
| Lifecycle（開発版） | 期限監視・疑似時計、明示登録、冪等発行・候補登録、選択CAの固定。実機適用は未実装 |
| 配布品質 | 再現可能なソースZIP、SHA-256 Manifest、全バイト厳格検証、4環境CI |

## インストール・起動

新規checkoutまたはレビュー済み開発ビルドの `x509-provisioning-lab_v0.4.0_WS04_FIX01_SOURCE.zip` を使用します。GitHubが自動生成するSource code ZIPとは異なります。Python 3.11以上、厳格な全試験にはGit・OpenSSL CLI 3以上が必要です。CI対象はWindows／Ubuntu × Python 3.11／3.13です。

Windows PowerShellでリポジトリ直下から実行します。

```powershell
py -3.13 -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -r requirements.txt
& $py run_x509lab_v2.py --version
& $py run_tests.py
```

バージョンは `0.4.0.dev4` です。Linuxでは `.venv/bin/python` を使用できます（[英語README](README.md)参照）。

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

`FIXTURE_READY`／`INTENDED_FAULT_CONFIRMED` は異常fixtureの準備・検査成功であり、実機DUT試験の合格ではありません。KU、Root期限、疑似失効などのTLS拒否結果は相手の検証ポリシーに依存します。実機の自動更新・適用・ロールバック、RTC異常・更新通信断、汎用TLS相手シミュレータ、専用Web GUIは未実装です。

## 配布ZIPの確認・作成

レビュー済み開発ビルドのSHA-256と取得したZIPを比較してから展開します。信頼済みcheckoutのスクリプトで検証・作成できます。

```powershell
& $py scripts/verify_archive.py PATH_TO_ZIP --canonical
& $py scripts/package_source.py --out-dir ../release-output
```

`--canonical` では検証済みメンバーから正規ZIPを再構築し、入力の全バイトと比較します。Receiptはビルド情報であり、独立承認の証明ではありません。正式公開は対象commitの4環境CI、再現性ジョブ、独立評価の承認後に行います。[v0.3.0の履歴公開手順](docs/V030_FINAL_RELEASE_ja.md)参照。WS-04は正式公開対象ではありません。

## ドキュメント

| 資料 | 内容 |
|---|---|
| [正常系クイックスタート](docs/V2_QUICKSTART_ja.md) | Lab構築、DUT／Peer発行、更新 |
| [正常API契約](docs/V2_API.md)／[設計](docs/V2_DESIGN.md) | API・CLI・DB・認可 |
| [異常系API／CLI](docs/V030_WS04_ja.md) | 24プロファイルの生成・検査・出力 |
| [結合試験報告](docs/V030_WS05_ja.md) | ネイティブTLS、互換性、試験範囲 |
| [RC2修正記録](docs/V030_WS06_RC2_ja.md) | ZIP厳格検証・回帰試験 |
| [正式版公開手順](docs/V030_FINAL_RELEASE_ja.md) | CI、証跡、公開ゲート |
| [旧CLI操作](docs/LEGACY_QUICKSTART_ja.md) | v0.1互換の直接発行 |

旧版から移行する場合はサーバ停止後、DBと対応する成果物をまとめて安全な場所へバックアップしてください。正常DB Schema 2／Fault DB Schema 1は維持し、Lifecycle DB Schema 1/2/3のみ4へ移行します。ダウングレードは保証しません。[既存版からの移行注意](docs/V022_NORMAL_PROFILE_ja.md)も参照してください。

旧工程の記録は[リリースノート](RELEASE_NOTES.md)と `docs/` に保存しています。過去の報告に記載された版番号やHOLD判定は当時の状態です。生成された `artifacts/`、秘密鍵、トークン、DBはGitへ登録しないでください。

[MIT License](LICENSE) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)
