# WS-05 FIX01 — Windows integration test portability

## 対象・判断
WS-05の配布ソースを基準に、Windows 11 / Python 3.13.17 / Python SSL OpenSSL 3.5.9 / Git for Windows OpenSSL CLI 3.2.4 のユーザー実行ログを分析した。OpenSSL CLI確認は成功、263件の試験は258成功、1 failure、1 error、3 skip。実Junction 2件は成功した。G02は引き続き保留。

| ID | 現象 | 原因・対応 |
|---|---|---|
| W05-01 | I02 missing_intermediate / DUT、WinError 10054 | TLS 1.3でサーバーがクライアント証明書を拒否した場合、クライアントのread/writeがSSL例外ではなくTCP resetを返す可能性がある。旧試験はssl.SSLErrorしか捕捉しなかった。検証側・検証コード・双方のデータ交換結果を照合。単なる切断・タイムアウトを異常系のPASSにしない。実ZIPを使う独立OpenSSL oracleも実行。 |
| W05-02 | T20: 表示されたソースは0.2.2、実行された比較は0.2.0 | 過去ZIPのtest_v2.pyは同一サイズ・同一日時で、期待値のみ異なる。この条件では上書き展開後に古いtimestamp-based pycが使われ得る。実機のpycは未入手のため原因の確定は不可。新規キャッシュprefixを子プロセス全体に適用。pyproject.toml、package version、OpenAPI、health、CLIを突合。FIX01 ZIPの固定日時も変更。 |
| W05-03 | Windowsで3件のSymlink試験skip | file symlink作成権限がないと、検証に到達せずskip。特にFault Storeのhardlink試験も未実施になった。権限がある場合は実file symlinkを維持。WinError 5/1314に限り、ローカルでは実directory Junctionで同じファイルアクセス経路の拒否を検証。hardlinkは独立して必ず実行。 |

## Windows実行方法
新規ディレクトリにソースZIPを展開する（以前のソースへの上書きは禁止ではないが非推奨）。既存のartifactsや仮想環境を消す必要はない。試験は使い捨てデータを使用する。

```powershell
py -3.13 -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -r requirements.txt
$gitOpenSSL = 'C:\Program Files\Git\usr\bin'
if (-not (Get-Command openssl -ErrorAction SilentlyContinue)) {
    if (-not (Test-Path (Join-Path $gitOpenSSL 'openssl.exe'))) { throw 'OpenSSL CLI 3.x is required' }
    $env:Path = "$gitOpenSSL;$env:Path"
}
openssl version
$evidence = Join-Path $env:TEMP ('x509-ws05-fix01-' + [guid]::NewGuid().ToString('N'))
& $py scripts/run_integration_ci.py --out-dir $evidence
$rc = $LASTEXITCODE
Get-Content (Join-Path $evidence 'integration-ci.json') -Encoding UTF8
Write-Host "Exit code: $rc"
explorer.exe $evidence
```

Windowsでの期待値: 268テスト、FAIL/ERROR/SKIP=0、status PASS（ローカル）。実Junction 2件は引き続き必須。`link_checks` に3件の実測方式を表示する。`directory_junction` はfile symlinkの試験実績ではない。権限が原因でないエラー、Junction作成失敗、hardlink作成失敗は合格にしない。GitHub Actionsでは `--require-real-symlinks` を指定し、実file symlinkを必須にする。Windowsで厳格実行する場合は開発者モードまたはシンボリックリンク作成権限のあるセッションを用意し、次のように実行する（管理ポリシーを変更する必要がある場合は管理者に相談）。

```powershell
$evidence = Join-Path $env:TEMP ('x509-ws05-fix01-strict-' + [guid]::NewGuid().ToString('N'))
& $py scripts/run_integration_ci.py --require-real-symlinks --out-dir $evidence
```

試験数は旧263件に回帰5件を追加した268件。TLS失敗判定、部分read、同一サイズ・日時pycの再現、リンク復元を追加。正常PKI、API、Fault Generator、Inspector、DBスキーマ、runtime 0.2.2は変更しない。配布物とパッチはソースのみ。Windows実機の修正後試験とCI 4環境は未実施。G02判定はそれらの実績を確認した後に行う。
