# v0.2.2 テスト報告 — Normal Profile Validation

## 対象・環境

v0.2.1配布ZIPを独立の作業ディレクトリへ展開し、manifest 50件の検証に合格したベースラインから修正した。前回再AssessmentのR01〜R16をテスト探索対応のハーネス変更のみで取り込んだ。ユーザーの実鍵・APIトークン・稼働データは使用していない。

- Linux x86_64、Python 3.13.5、OpenSSL 3.5.5、SQLite 3.46.1
- cryptography 46.0.4、FastAPI 0.128.2、Pydantic 2.13.5、Uvicorn 0.48.0、httpx 0.28.1（既存requirements.txtと一致）

## 回帰・追加試験（作業ソース）

| Suite | PASS | FAIL | SKIP | 計 |
|---|---:|---:|---:|---:|
| legacy | 32 | 0 | 0 | 32 |
| v0.2.0 | 26 | 0 | 0 | 26 |
| v0.2.0 Assessment回帰 | 18 | 0 | 0 | 18 |
| v0.2.1 Hardening | 11 | 0 | 1 | 12 |
| v0.2.1独立再Assessment由来 | 16 | 0 | 0 | 16 |
| v0.2.2 SAN追加 | 12 | 0 | 0 | 12 |
| 合計 | 115 | 0 | 1 | 116 |

`V022_TEST_OUTPUT.txt` は作業ソースでの実行証跡。H12実Windows JunctionのみLinuxのためskip。R13・R14は従来失敗した入力の通常/外部CSR経路ともHTTP 400となり合格。R15正常SAN・R16実HTTPSループバックも合格。R01〜12等の既存判定基準は維持。既存のバージョン表示アサーションのみ0.2.2へ更新。

| ID | 追加試験 | 結果 |
|---|---|---|
| N01 | URI正常構文・percent tripletと文字列保持 | PASS |
| N02 | 不正percent encoding・禁止文字・最大長 | PASS |
| N03 | scheme/authority/host/port/IPv6の境界値 | PASS |
| N04 | DNS大小文字・単一ルートドット・ラベル/全体長 | PASS |
| N05 | IPv4/IPv6・zone ID・CIDR・不正アドレス | PASS |
| N06 | 正規化後の重複と32/33件境界 | PASS |
| N07 | 署名が正しいが不正SANを持つLeafの独立検証拒否 | PASS |
| N08 | 通常発行拒否時のDB/audit/冪等キー/ファイル不変、正常リトライ | PASS |
| N09 | 署名済み不正CSR（PEM/DER、正常SAN上書き指定含む）拒否・非破壊 | PASS |
| N10 | 外部CSR更新の不正入力拒否と正常再試行 | PASS |
| N11 | 正常な外部DER CSR、DNS/IP正規化、チェーン検証 | PASS |
| N12 | v2 CLIのINVALID_SAN・終了コード2・非破壊 | PASS |

## アップグレード試験（別実行、上の116件に含めない）

| 項目 | 結果 |
|---|---|
| 実v0.2.0で作成した正常データのv0.2.2移行 | PASS |
| 実v0.2.1で作成した正常データのv0.2.2移行 | PASS |
| v0.2.1の不正URI Leaf（2世代）および不正DNS外部CSRの保全 | PASS |
| 不正SANのverify拒否3件、旧発行/更新再送拒否3件 | PASS |
| 不正URIを引き継ぐ新規更新拒否、正常な更新成功 | PASS |
| 旧不正データのpublic export 3件（検証を意味しない） | PASS |
| 旧成果物ハッシュ、拒否後のDB全4テーブル一致 | PASS |
| 正常履歴の冪等再送、schema 2保持 | PASS |

`V022_UPGRADE_RESULT.json` および `V022_NORMAL_UPGRADE_RESULTS.json` に結果を収録。初回のアップグレード試験ではテストハーネスのSQLite行tupleとJSONのlistの比較差により失敗した。ハーネスのみ修正し、再実行は成功した。製品のデータ更新による差ではない。追加テストの初回試行でテスト用SQLite接続の未close警告があったためテスト側を修正した。

## RA対応の判定

- RA-01: 実装・修正試験合格（R13/R14、N01–03、N07–10、旧版データ試験）。
- RA-02: 実装・修正試験合格（N04–06、N08/09/11/12）。
- RA-03: `V2_DESIGN.md` の旧記載を修正。起動・readyで全ファイルハッシュ/manifest検査を行う仕様を明記（R08、R11）。

## 残課題・制限

今回の実行はLinux/Python 3.13.5。Windows/Python 3.11実行、Windows実Junction、CIマトリクス、実LAN/実DUT、依存の脆弱性監査は未確認。ユーザーによるv0.2.1 Windows通常動作確認はv0.2.2の実機試験の代用にしない。URIの許容構文はラボの正常プロファイルに限定され、scheme固有の意味、URI到達性、汎用RFC 5280パス検証等は対象外。今回の結果は修正開発側の検証であり、正式な独立再Assessmentや第三者監査とは区別する。Fault Injection（v0.3.0）は未着手。
