# v0.4.0 WS-06 FIX01 — SQLite Journal Concurrency Hardening

## 1. 原因・修正対象

- ベースライン: WS-06 commit `e499898c56312fb3065bbc89a708d48e9f2b9132`、tree `c161400e93d579ae6aca934c9a3b439276f5868f`。
- [失敗CI](https://github.com/Dorebom/x509-provisioning-lab/actions/runs/48065778778): Windows/Python 3.11のみ494件中493 PASS/1 FAIL（448.401秒）。`test_run_advance_replay_and_parallel` のHTTP応答200/409および再送照合は成功したが更新操作数0（期待1）。タイムアウトではない。他3環境の回帰・互換性ゲートはPASS。再現性ジョブはSKIP。
- `LifecycleStore._layout()` の補助ファイル検査が存在確認後に再度属性を取得しており、正常な別接続のCOMMIT/ROLLBACKでSQLiteジャーナルが消失すると `LC_NOT_READY` となる競合を確認。制御された実ジャーナル消失試験でCIと同型の症状を再現した。CIには内部Stepレポートがなく、その直接原因が同一かは未確定。

## 2. 修正仕様

`_regular(path, optional=False)` は親パスの既存リンク検査後、対象を追跡しない `lstat()` で1回取得する。`-journal`、`-wal`、`-shm` の対象ファイルが存在しない場合に限り、`FileNotFoundError` を許容する。DB本体は必須。`stat.S_ISLNK`、Windows reparse属性、通常ファイルかつlink count 1を同じ属性スナップショットから検査。リンク先消失を理由にシンボリックリンクを許容しない。アクセス拒否、I/O異常、想定外メンバー、DB欠落・破損は引き続き拒否。DBファイルや補助ファイルの削除、再生成、強制回復は行わない。OSユーザーを信頼境界とする既存設計を維持し、悪意ある同一OSユーザーによる属性検査後の置換を完全に防止する機能ではない。

## 3. 回帰と診断

| 試験 | 内容 |
|---|---|
| test_optional_sidecars_absent_but_main_database_required | 3補助ファイル欠落正常・本体欠落停止 |
| test_real_journal_disappears_at_validation_boundary | 実SQLiteジャーナルのCOMMIT/ROLLBACK時消失 |
| test_sidecar_hardlinks_and_directories_refused | 各補助ファイルのhardlinkとディレクトリ拒否 |
| test_sidecar_permission_and_io_errors_fail_closed | 各補助ファイルのアクセス拒否・I/O失敗を無視しない |
| test_sidecar_real_links_and_dangling_links_refused | 実リンク（厳格CIでは3種類の実file symlink必須）とdangling link拒否 |
| test_sidecar_reparse_attribute_refused_from_same_stat | Windows reparse属性を模擬し単一statから拒否 |
| test_journal_disappearance_during_scenario_renewal | 実ジャーナル消失を更新開始時に注入しSTAGED・1操作・冪等再送を検証 |

既存並行シナリオ2試験ではHTTP応答に加えStep PASS、STAGED、エラーなし、操作ID、後続NOT_RUN、実発行数/操作数を確認する。失敗時は状態・エラーコード・判定等の限定された公開情報を出力し、要求本文や秘密情報を追加出力しない。

## 4. CI・配布

- Runtime 0.4.0.dev6、Readiness WS06、Normal/Fault/Lifecycle DB 2/1/5、既存公開契約を維持。
- 必須501件（旧494 ID + 新規7 ID）。旧版285件、WS-05 479件も引き続き固定。Windows skipなし、Linuxは従来の2件のみ。追加3種の実sidecar symlink証跡、旧版互換性、4環境ZIP全バイト比較を必須にする。
- CI Revision: `INTEGRATION_COMPATIBILITY_FIX01`。旧WS-06の証跡では合格不可。タイムアウト設定は変更しない。
- 配布名: `x509-provisioning-lab_v0.4.0_WS06_FIX01_SOURCE.zip`、work_package=WS06_FIX01、DEVELOPMENT_BUILD。
- CI Artifact: `x509lab-v0.4.0-ws06-fix01-validated-source`。正式公開ではない。4環境CI・独立レビューを通過後、WS-07へ移行する。
- ローカル実行: `python scripts/run_integration_ci.py --require-real-symlinks --out-dir <outside-source> --baseline-v030 <pinned-source> --baseline-ws05 <pinned-source>`。Git履歴から取得する場合は両baseline引数を省略する。

## 5. 制約

今回の修正はLifecycle Storeの補助ファイル検査に限定。Normal/Faultの発行・異常生成、状態遷移・DBスキーマ、認可、タイムアウトを変更しない。実機DUTへの適用は対象外。GitHubでのWindows試験と独立評価は別途必要。CI合格を独立承認や旧v0.3.0管理残件のクローズとみなさない。
