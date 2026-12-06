# v0.2.2 — Normal Profile Validation

- 目的: v0.2.1独立再AssessmentのRA-01〜RA-03を解消し、正常発行と次期Fault Injectionの境界を明確にする。
- ベースライン: v0.2.1配布ZIP（SHA-256 `16c646881634c2e76e3cdd0627ed3f07a2ac1f55ac895d154e1dec4516437e25`）。
- 範囲: v2サービス、REST、v2 CLIの通常Leaf発行・外部CSR・更新・検証・発行/更新の冪等再送。
- API基本パス `/api/v1`、DB schema 2、PKI階層、既存暗号方式、認可、旧v0.1固定プロファイルCLIは変更しない。

## 1. 修正要求

| ID | 修正内容 | 実装箇所 |
|---|---|---|
| RA-01 | URI SANの構文検査・全経路共通化 | `v2/san_profile.py`, `v2/pki.py`, `v2/service.py`, `v2/store.py` |
| RA-02 | DNS末尾ドット、IP zone ID、正規化、エラーコード | `v2/san_profile.py`, `v2/pki.py` |
| RA-03 | 起動時整合性検査の文書を実装と一致させる | `V2_DESIGN.md`, `V2_API.md` |

## 2. 正常SANプロファイル

RFC 3986の構文、RFC 5280 §4.2.1.6のURI SAN規則を参照し、ラボの通常発行に限定した構文プロファイルを定める。URI scheme固有の意味・名前解決・到達性、IDNA登録可否や汎用PKIX検証は対象外。URIの許容条件はRFCの構文に加えラボ固有の制約も含む。

| 種類 | 許容・正規化 | 拒否条件の例 |
|---|---|---|
| 共通 | 1〜1024文字の印字可能ASCII、空白なし。正規化後32件以下、重複なし | 空文字、制御文字、非ASCII、過大、重複 |
| URI | scheme（英字開始、英数字・`+.-`）、コロン、非空の階層部/opaque部。RFC 3986のpath・query・fragment・userinfo文字とpercent tripletを検査。入力文字列はそのまま保持 | 相対URI、`urn:`、`%`/`%0`/`%ZZ`、非許容文字、空の階層部 |
| URI authority | 非空のホストを必須とし、ラボでのFQDNは2ラベル以上のASCII DNS名、またはIPv4/ブラケット付きIPv6。portは存在する場合に十進0〜65535、空port不可。HTTP(S)はauthority必須 | 空host、単一ラベルhost、壊れたIP、IPvFuture、IPv6 zone ID、percent encoded host、範囲外port |
| DNS | 1〜63文字のASCII英数字/ハイフンのラベル、先頭末尾ハイフン不可、正規化後253文字以下。単一末尾ルートドットを除去し小文字化。単一ラベル（例 `localhost`）も許容 | 連続末尾ドット、空ラベル、ワイルドカード、アンダースコア、直接入力したUnicode |
| IP | 単一のIPv4/IPv6アドレスを`ipaddress`で解析し、X.509のバイナリIP値へ変換。Manifestは標準文字列表記 | IPv6 zone ID、CIDR、port、ブラケット、範囲外IPv4、曖昧な先頭ゼロ |

URIはデコード・再エンコード・小文字化・DNS解決を行わない。`%20`等の正しいpercent encodingは保持する。一般schemeのRFC 3986構文を扱い、URN/CoAP等を利用可能とするが、各schemeの追加規格（例 URN名前空間の登録・意味）までは検査しない。URI中の単一ラベルhostを必要とする場合は、試験用のFQDNまたはIPを使用する。DNS SANの単一ラベル許容とは別のルールである。IDNAはASCII A-label等のラベル構文のみ検査し、Unicodeの自動変換は行わない。URIに実際の秘密情報を入れないこと。

## 3. 適用経路

```mermaid
flowchart TD
    A[通常発行 API / CLI] --> B[共通 SAN profile]
    C[署名済み外部 CSR] --> D[署名・属性の検証]
    D --> B
    E[更新] --> B
    B --> F[Leaf発行]
    F --> G[証明書とCSRの検証]
    H[既存セット verify] --> G
    G --> B
    I[発行・更新の冪等再送] --> J[DB/ファイル/CA整合性]
    J --> K[保存済みLeaf・CSR・ManifestのSAN検査]
    K --> B
```

`pki.sans_to_x509()` を共通入口とする。外部CSRは署名を確認した上で、CSR自身のSANを検査する。APIに正常SANを別途指定しても不正なCSR SANを救済しない。証明書検証は、期待値との一致だけでなく署名済みLeafの実SANに対しても同じ規則を適用する。発行・更新の冪等再送でも保存済みLeaf、CSR、ManifestのSANを確認する。従来通り再送は現在の期限・失効を検証するものではない。

不正SANは原則 `INVALID_SAN`（HTTP 400）、JSONモデル違反は422、過去の発行/更新結果の再送で保存済みSAN違反を検出した場合は409を返す。CLIはFAIL、終了コード2。拒否によって証明書、世代、audit、idempotencyのレコードやファイルを追加しない。

## 4. 既存データの取り扱い

| 操作 | 旧版で発行した正常な保存データ | 旧版で発行した不正SANを含む保存データ |
|---|---|---|
| 起動 / ready | 整合性が正常なら利用可 | 整合性が正常なら利用可（証明書属性の適合判定ではない） |
| GET / list / public export | 取得可 | 調査・試験のため取得可 |
| verify | 正常チェーン等の条件を満たせば `VALID_LAB` | 正常検証拒否 |
| renew | 通常の更新規則で新世代発行 | 引き継ぐSANが不正なら拒否。新たな正常CSRと正常な保存Leaf SANでの更新は、通常更新条件に従う |
| 旧発行/更新Idempotency-Key再送 | 保存済みLeaf・CSR・Manifestが正常なら従来結果 | 保存済みSAN不正なら409 |
| 自動上書き/削除 | なし | なし |

旧APIが連続末尾ドット付きDNSを正常DNSへ変換して既に正常なLeaf/CSRを保存していた場合、履歴の冪等再送は保存済み実物を基準に扱う。元リクエスト文字列を再正規化しない。新規発行では同じ不正入力は拒否する。外部CSRそのものに不正DNSが残る場合はverifyおよび発行結果再送を拒否する。`export_state.chain_validation_performed`はfalseのまま。取得できることは証明書の正常性を意味しない。

DBスキーマの変更はなく、既存の公開・秘密ファイルやmanifestを変更しない。旧不正データを自動修復・上書きしてはいけない。必要なら別のsubject_idやラボで正常証明書を発行する。v0.3.0の異常データ生成専用経路は未実装。

## 5. 更新手順

1. 旧v0.2.xのサーバ/CLIを停止し、ソースと `artifacts/` を保護された場所へバックアップする。
2. v0.2.2を別ディレクトリに展開して、依存をインストールし `python run_tests.py` を実行する。
3. 正常な旧 `artifacts/v2-repository/` をディレクトリ単位で移す。スキーマ移行は不要。新旧を同時起動しない。
4. 従来のパスフレーズ、APIトークンを設定し、`python run_server.py` で起動する。
5. `/api/v1/health` のversionが0.2.2、`/api/v1/ready` が200であることを確認する。既存正常セットをverifyし、新規発行・更新も確認する。
6. 旧不正SANの検証拒否は意図した新仕様である。旧データを削除せず保全する。

### 回帰・独立再Assessmentの再試験

- `python run_tests.py` : 全テスト。
- `python run_tests_v2.py` : v2関連テストのみ。R01〜R16は前回独立テストのアサーションを変更せず取り込んだ。実行ルート指定をテスト探索対応に変更した。
- `python scripts/check_upgrade.py /path/to/old-checkout` : v0.2.0/v0.2.1の正常データ引き継ぎ。
- `python scripts/check_upgrade_v022.py /path/to/v0.2.1-checkout` : 実際の旧コードで不正SANを含むデータを生成し、v0.2.2での非破壊性・検証拒否・再送拒否・正常データ更新を確認する。ユーザーの実リポジトリを操作しない。

## 6. 参照規格

- RFC 3986, §2.1, §3, Appendix A: https://www.rfc-editor.org/rfc/rfc3986
- RFC 5280, §4.2.1.6: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6

試験専用の制約付きプロファイルであり、規格全体への準拠、TLSスタックによる受理、商用CAのセキュリティを保証しない。
