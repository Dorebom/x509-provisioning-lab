# v0.2.1 テスト報告

## 実行環境と対象

- Linux x86_64 / Python 3.13.5 / Python SSL OpenSSL 3.5.5 / OpenSSL CLI 3.5.5 / SQLite 3.46.1
- cryptography 46.0.4, FastAPI 0.128.2, Pydantic 2.13.5, Uvicorn 0.48.0, httpx 0.28.1（既存環境のピン留め済み依存を利用）
- v0.2.0配布ZIPを新規展開し、独立Assessment成果物の実テストコードを使用。GitHubリポジトリへの変更なし。
- すべて一時リポジトリ・合成の試験用秘密情報を使用。利用者の実データ・実トークンを使用しない。

## 集計

| Suite | PASS | FAIL/ERROR | SKIP | 合計 |
|---|---:|---:|---:|---:|
| v0.1 regression | 32 | 0 | 0 | 32 |
| v0.2.0 regression | 26 | 0 | 0 | 26 |
| Assessment regression | 18 | 0 | 0 | 18 |
| v0.2.1 hardening | 11 | 0 | 1 | 12 |
| 合計 | 87 | 0 | 1 | 88 |

別途、v0.2.0のコードで生成したリポジトリをv0.2.1で開くアップグレード試験もPASS。外部CSRの属性保持、冪等キー2件の再送、旧世代保持と新世代の検証、スキーマ移行不要を確認。独立Assessment由来のA13は、旧/healthの意味を変更せず新設/readyに対してDB消失を検査する仕様に改訂。その他17件は元の期待値を保持した。ハーネスのパス指定のみ統合テスト向けに変更。

## 新規境界テスト

| ID | 内容 | 結果 |
|---|---|---|
| H01 | 改変時の冪等拒否、正常・失効済み再送の同一性、余分な世代なし | PASS |
| H02 | 固定中間CAの欠損時、Leaf発行/CA発行の冪等再送拒否 | PASS |
| H03 | Root成果物改変時の冪等再送拒否 | PASS |
| H04 | 外部DER CSRのCN/O/OU保持、更新・再起動、実際のSubject不一致拒否 | PASS |
| H05 | 全booleanの非boolean拒否、正常boolean、CLI共通モデル | PASS |
| H06 | 発行/検証日時モデルの不正時刻・UTC境界拒否、正常オフセット、期限境界 | PASS |
| H07 | トークン31/32/64/4096/4097文字、文字種、スコープ付き設定 | PASS |
| H08 | /ready正常、成果物欠損、孤立ディレクトリ、復元時正常 | PASS |
| H09 | PEM/DER exportの中間CA失効状態、元manifest不変 | PASS |
| H10 | legacy予約パス相対/絶対/大小文字、通常ラボ維持 | PASS |
| H11 | is_junction非依存のreparse属性判定（模擬lstat） | PASS |
| H12 | Windows mklink /Jで作成した実junctionをv2/legacyで拒否 | SKIP: Linux |

## 実行方法

```powershell
$py = '.\.venv\Scripts\python.exe'
& $py run_tests.py
& $py run_tests_v2.py
# 旧v0.2.0を別ディレクトリに展開してから実行
& $py scripts/check_upgrade.py 'C:\path\to\v0.2.0\x509-provisioning-lab'
```

実行ログ `V021_TEST_OUTPUT.txt` と `V021_UPGRADE_RESULT.json` はソース展開環境での実測値。A01のOpenSSL CLIがPATHにない場合は該当テストがskipになる。GitHub ActionsのWindows/Ubuntu × Python 3.11/3.13マトリクスを維持。実Windows junctionテストをWindowsのジョブで実行する構成としたが、今回のローカル環境はLinuxのみ。

## 判定と残作業

AS-01〜09はコード修正と実行テストが成功、AS-10は実装および模擬確認成功・実Windows確認待ち。v0.2.0で見つかった9件の独立テスト不一致は新契約で解消。開発者による修正確認であって第三者監査や独立再Assessment完了とはしない。Windows/Python 3.11・3.13、実際の対象デバイス、LAN HTTPS、ブラウザでのSwagger描画、依存ライブラリの脆弱性調査は未確認。v0.3.0の実装には着手していない。
