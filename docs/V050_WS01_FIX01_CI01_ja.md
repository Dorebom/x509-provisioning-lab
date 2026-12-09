# v0.5.0.dev3 — WS-01-FIX01-CI01 SQLite Sidecar Unlink Race

## 発生事象

GitHub Actions run 48318511529、対象 commit `586b075f1ac365e1714de6a0e4bac2bb37548a3b` / tree `cb2cc81c8d0aa6888e0df796c90d3e1b481b85eb`。Ubuntu/Python 3.11の `test_fault_store.FaultStoreTests.test_concurrent_scenario_and_run_replay` が `fault/store.py` の `_regular(..., optional=True)` で `FAULT_ARTIFACT_CORRUPT: Expected independent regular file` を発生させた。593件中1 error、2許容skip。Ubuntu/Python 3.13、Windows/Python 3.11/3.13は成功。集約ジョブはskip。実際に失敗時に取得されたstat値は元ログに含まれないため、リンク数0が観測されたという点は推定である。

## 原因機構と修正契約

SQLiteの通常のjournal unlinkとPOSIX lstatの競合により、既にunlinkされた通常ファイルのinodeを観測し `st_nlink == 0` が返ることがある。従来のFileNotFoundError許容だけではこの観測に対応できない。

- `v2/store.py:lstat_sqlite_member` は、呼出元がoptionalと指定した通常ファイル・非reparse・nlink=0の場合のみ、同じ名前をlstatで再観測する。最大8観測。FileNotFoundErrorの処理と他の検査は元の呼出元に委ねる。
- Fault/Lifecycleの `_regular` が共通処理を使用。Communicationは既存どおりLifecycleの検査を使用する。optional指定はSQLiteの-journal/-wal/-shmに限定される。
- 再観測時に消失が確認された場合のみ従来のoptional欠如として扱う。nlink=1の正常な通常ファイルなら既存検査に従い、symlink/reparse/hardlink/非通常ファイル/I/O異常/8回連続のnlink=0は拒否する。DB本体・永続初期化ロック・証跡ファイルには再観測例外を適用しない。
- DB schema、予約容量、トランザクション、認証・認可、既存テストのskip方針を変更しない。既存のOSユーザー境界・協調プロセス限定という脅威モデルを維持。同一OSユーザーによる悪意のある差替えを完全に排除する変更ではない。

## 検証計画

`V050_WS01_FIX01_CI01_REQUIRED_TESTS.json` に5つの必須テストIDを追加。旧593件を保持し計598件（Linuxのみ従来のJunction 2件skip）。実際のSQLite commit/rollbackとunlink後のinode stat（POSIXではfstat、Windowsでは同じstat観測の合成）、再作成、置換された不正なファイル、再観測時のI/O異常、必須ファイル拒否を評価する。既存のFault並行処理・16件実リンク検証・5世代互換性・4環境Canonical ZIP比較を維持する。CI revision `COMMUNICATION_RECOVERY_CAPACITY_FIX01_CI01`。新候補に対する全5ジョブ合格、R2再レビュー・責任者承認は別途必要。
