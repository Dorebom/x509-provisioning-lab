# X.509 Provisioning Lab — 日本語ガイド

## v0.3.0 リリース候補 RC2（WS-06）

ランタイム・CLI・OpenAPI・healthを0.3.0に更新。24種類の異常生成を明示的に有効化して使用（既定無効）。正常DB Schema 2、Fault DB Schema 1を維持。[リリース候補ガイド](docs/V030_WS06_ja.md)、[正常系クイックスタート](docs/V2_QUICKSTART_ja.md)、[異常系API/CLI操作](docs/V030_WS04_ja.md)。WS-05 FIX02のG02は4環境CIで合格。RC1は4環境CIと再現性検証に合格したが、マージ後レビューでZIPメンバー外バイトの検証漏れが判明。RC2では検証済みスナップショットを正規再構築し、全バイト一致を必須とする。[RC2修正・検証ガイド](docs/V030_WS06_RC2_ja.md)。RC2の最終承認は独立AssessmentおよびRC2のCIを確認して行う。ソースZIPは改行変換禁止、UTF-8順序、固定メタデータ、非圧縮で生成。以下は過去の工程記録。


## v0.3.0 開発途中成果物 — WS-05 FIX02

日本語Windowsの `mklink /J` 出力をバイナリ取得に統一しました。実Junction拒否の試験と厳格CIの条件を維持します。[修正仕様・再実行手順](docs/V030_WS05_FIX02_ja.md)。ランタイムは0.2.2のまま。G02は実機・CI実績待ちです。

## v0.3.0 開発途中成果物 — WS-05 FIX01

Windows結合試験ログで検出されたTLS切断判定・古いPythonキャッシュ・リンク権限の問題に対応。[修正報告・実行手順](docs/V030_WS05_FIX01_ja.md)。ランタイムは0.2.2のまま。G02はCI実績待ち。

## v0.3.0 開発途中成果物 — WS-05（履歴）

実HTTP/HTTPS、24種類の出力証明書による外部検証、mTLS、並行・強制終了、旧版実データ互換性を検証。Linuxで263件中261件成功・失敗0件・Windows実Junction 2件skip。G02最終判定は4環境CIの実行結果待ちです。[WS-05報告・検証手順](docs/V030_WS05_ja.md)。今回のnative TLSはKU異常を許容したため、digitalSignature必須ポリシーの有無を区別します。正式版はWS-06。

## v0.3.0 開発途中成果物 — WS-04

24種類の異常生成をREST API・CLIから操作可能。`X509LAB_ENABLE_FAULTS=1` で明示有効化し、異常操作・秘密鍵出力を独立認可します。DUT/Peer別ZIP、監査、Readiness対応済み。[操作・実装・試験報告](docs/V030_WS04_ja.md)。正式版はWS-06、結合試験と独立Assessmentは未実施。

## v0.3.0 開発途中成果物 — WS-03

異常生成カタログ全24種類を内部エンジンで実装。Root期限切れ、署名値のみの異常、CA属性不正、階層制約超過、未知critical拡張、新旧世代混在の6種類を追加しました。WS-02の既存Runも再検査・内部鍵組立可能。正常APIと両DBスキーマを維持し、公開REST/CLI・ZIP/鍵出力はWS-04予定です。[WS-03実装・試験報告](docs/V030_WS03_ja.md)を参照してください。

## v0.3.0 開発途中成果物 — WS-02

18種類のCore Fault生成、正常スナップショット、独立Inspector、Runの原子的公開・再送を実装。残り6種類はWS-03、公開HTTP/CLI・ZIP/鍵出力はWS-04予定。正常系DB/APIは変更していません。[WS-02実装・試験報告](docs/V030_WS02_ja.md)を参照してください。

## v0.3.0 開発途中成果物 — WS-01

Faultカタログ、厳格なScenarioモデル、固定世代参照、独立SQLite／Run保存、冪等性・認可基盤を実装。異常証明書の生成器・公開REST API／CLIは未接続です。正常系DBスキーマ2と既存API契約は維持しています。[WS-01実装・テスト報告](docs/V030_WS01_ja.md)を参照。

## v0.3.0 開発途中成果物 — WS-00

QA-01（空SAN拡張CSRの拒否）を修正。SAN拡張なしのCSRは従来どおり許容。正式v0.3.0ではなく、ランタイム・APIのバージョンはWS-06まで0.2.2を維持します。Fault Injectionは未実装です。[実装・品質ゲート](docs/V030_WS00_ja.md)を参照。

## v0.2.2 — Normal Profile Validation

通常発行、外部CSR、更新、検証、発行/更新再送のSAN構文検証を共通化しました。既存データは上書きせず、不正な旧SANは正常検証・再送で拒否します。DBスキーマの変更はありません。[正常プロファイル・更新手順](docs/V022_NORMAL_PROFILE_ja.md)、[テスト報告](docs/V022_TEST_REPORT_ja.md)を参照してください。

## v0.2.1 — Reliability & Validation Hardening（旧リリース）

v0.2.0の独立Assessmentで指摘されたAS-01～AS-10を対象とした保守版です。[修正仕様・更新手順](docs/V021_HARDENING_ja.md)と[テスト報告](docs/V021_TEST_REPORT_ja.md)を参照してください。APIの基本パスとDBスキーマを維持し、`/ready`を追加しました。

共通Root CA配下の複数中間CA、DUT/Peer証明書セット、外部CSR、発行API、更新・世代管理に対応しました。新機能の起動・操作手順は **[v0.2 クイックスタート](docs/V2_QUICKSTART_ja.md)** を参照してください。下記は従来のv0.1互換CLIの説明です。

開発・結合試験で使う**ローカルX.509証明書発行ツール**です。暗号化されたCA秘密鍵・主体の秘密鍵の生成、CSR作成、X.509 v3証明書の発行、模擬インストール、検証、失効模擬に対応します。

**試験専用**です。公的に信頼される認証局でも、本番の鍵管理基盤でもありません。

## 推奨実行（Windows / Python 3.13）

展開したフォルダでPowerShellを開きます。

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe run_tests.py
.\.venv\Scripts\python.exe run_x509lab.py demo --root example
.\.venv\Scripts\python.exe run_x509lab.py verify-demo --root example
explorer.exe .\artifacts\example
```

`demo`実行時にはCA用と主体秘密鍵用の**別々のパスフレーズ**を入力します。検証時は主体秘密鍵用の値を入力してください。

## 任意の主体の証明書を作成

```powershell
$py = '.\.venv\Scripts\python.exe'
& $py run_x509lab.py init-ca --root sample
& $py run_x509lab.py new-identity --root sample --subject-id application-a
& $py run_x509lab.py issue --root sample --subject-id application-a
& $py run_x509lab.py provision --root sample --subject-id application-a
& $py run_x509lab.py verify --root sample --subject-id application-a
```

すべての出力は `artifacts/sample/` 以下です。生成した秘密鍵の暗号化だけでは、共有・公開してよいという意味にはなりません。フォルダ全体をGit管理・ZIP配布しないでください。

## 注意事項

- 暗号処理は実際に行いますが、証明書チェーンの一般的な完全検証器ではありません。
- 失効はローカルの拒否リストで再現し、CRL/OCSPは提供しません。
- 対象証明書はテスト用のURI型SANです。一般的なWebサーバー用のDNS SANは生成しません。
- P-256 / ECDSA-SHA256、`clientAuth` と `serverAuth` の両EKUを用いる固定の試験用プロファイルです。
- ソースだけの再配布は `python scripts/package_source.py` を使用します。`artifacts/`を配布ZIPに含めません。

英語の[README](README.md)と[セキュリティ上の注意](SECURITY.md)も参照してください。
