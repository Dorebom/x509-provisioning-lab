# WS-05 FIX02 — Native command output portability

## 対象と実測（Windows FIX01）

ユーザー提供ログ: `Pasted text(20261206-064230).txt`。Windows 11、Python 3.13.17、Python SSL OpenSSL 3.5.9、CLI OpenSSL 3.2.4。268件中267成功、1 ERROR、0 SKIP、102.214秒。FIX01のTLS異常試験、T20のバージョン照合、3件のリンク試験（実directory Junctionによる代替）は成功した。Fault側の専用実Junction試験も成功したが、H12は実Junctionの検証に到達できなかった。正式G02は保留。

## W05-05: H12のネイティブコマンド出力デコード異常

`test_hardening.py::test_H12_real_windows_junction_rejected` で `cmd.exe /d /c mklink /J` を `capture_output=True, text=True` で実行していた。FIX01のCIランナーは `PYTHONUTF8=1` を継承するため、Pythonは既定のパイプデコードにUTF-8を使用するが、Windowsネイティブコマンドは必ずしもUTF-8を出力しない。ユーザーログではreader threadで0x82のUTF-8デコードエラーが発生し、stdoutがNoneとなり、assertの診断文字列 `result.stdout+result.stderr` の評価時にTypeErrorが発生した。実際のコマンド出力バイト列は未取得のため、具体的なコードページとmklinkの終了コードは断定しない。CP932は再現試験の入力例。

## FIX02仕様

- `tests/link_test_support.py` に `create_directory_junction` を追加。native cmd.exeのstdout/stderrをバイト列として取得 (`text=False`)。言語依存メッセージの解析をしない。非ゼロ終了時は終了コードと生バイトのreprを残して失敗。15秒のタイムアウトも失敗。UTF-8ログ設定は維持。
- H12、Faultの専用Junction試験、リンク権限制約時のJunction代替処理の全てで同じヘルパーを使用する。専用試験の作成失敗はSKIPでなく失敗とする。
- H12では実reparse pointの存在とマーカーの参照先を確認し、既存v2パス検査のUNSAFE_PATHおよび旧CLIのROOT_LINK_REJECTEDを厳格に照合する。Junction除去後にリンク先マーカーが保存されたことも確認する。
- 実Windows Junction試験2件の必須条件、厳格CIでのfile symlink必須条件、正常系・異常系の既存合格条件を維持。CIの最小実行件数を271に更新し、証跡のrevisionをFIX02とする。
- 製品ソース、DB、証明書の生成・検証仕様、ランタイム0.2.2は変更しない。Windows実機の再試験が必要。

## 新規回帰テスト

`tests/test_ws05_fix02.py` に3件追加。UTF-8モードの実子プロセスでCP932のstdout/stderrを出力する試験（Windowsコマンドの置換のみ）で、成功・非ゼロ終了を確認し、タイムアウトを合格させないことも確認する。Windows実Junctionの検査をこの代替テストで済ませない。

## Windowsの再試験

新しいフォルダに展開、または確認済みFIX01のソースへ差分適用。通常の仮想環境を使う。試験データは一時領域を使用するが、事前に運用中のサーバーを停止し、既存artifactsを別途保管しておくことを推奨する。

```powershell
py -3.13 -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -r requirements.txt
$env:Path = 'C:\Program Files\Git\usr\bin;' + $env:Path
openssl version
$env:PYTHONUTF8 = '1'
# H12の単独再試験（UTF-8モードで明示的に実行）
$env:PYTHONPATH = (Join-Path (Get-Location) 'src') + ';' + (Join-Path (Get-Location) 'tests')
& $py -m unittest test_hardening.Hardening.test_H12_real_windows_junction_rejected -v
# H12が成功したら全回帰
$evidence = Join-Path $env:TEMP ('x509-ws05-fix02-' + [guid]::NewGuid().ToString('N'))
& $py scripts/run_integration_ci.py --out-dir $evidence
$rc = $LASTEXITCODE
Get-Content (Join-Path $evidence 'integration-ci.json') -Encoding UTF8
Write-Host "Exit code: $rc"
explorer.exe $evidence
```

Windowsローカル期待値: 271件、FAIL/ERROR/SKIP=0、status PASS、revision FIX02。`link_checks` は実測した方式のまま。G02の正式判定は4環境の厳格CIと実旧版互換性の証跡を要求する。Linuxの確認はWindowsの実Junction成功を意味しない。厳格なWindows CIは引き続き `--require-real-symlinks` を指定する。
