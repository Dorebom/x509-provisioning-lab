# v0.5.0.dev2 — WS-01-FIX01 Recovery Capacity Reservation

TEST ONLY / 開発版 / R2-CM-001 (High) 対応。旧版CI合格コミット `fd6c09cc07814280357d4235ea06f5e7eb373ac2`、Tree `f5cf5baa8210abe2c3775fbeb0cd93181e7ad3a1`、[CI Run 48308669812](https://github.com/Dorebom/x509-provisioning-lab/actions/runs/48308669812) を起点とする。WS-02、外部公開、責任者によるWS-01完了承認は未実施。

## 仕様と不変条件

SQLiteの設定ページ上限 H = floor(max_db_bytes / page_size) を変更しない。P は PRAGMA page_count（freelistを空き容量に加算しない）。未解決Attempt集合 A は INTENT_RECORDED の永続行。各Attemptの KEY_USE 未記録時の予算 K_i と Abandonの予算 C_i を実DBから計算する。通常処理の上限 S = H - sum(K_i + C_i)。新規beginは新AttemptのK_i+C_iも先に控除する。正常なコミット後は P + sum(K_i + C_i) <= H。全ての容量計算、max_page_count設定、変更、事後検査をBEGIN IMMEDIATEで直列化する。SQLiteが既存page_count未満への上限設定を自動補正する点を戻り値で検査する。

| 処理 | 許容上限と不変条件 |
|---|---|
| create | S。既存Attemptの復旧予約は消費不可。 |
| begin / retry | S から新Attemptの予算を控除。成立しない場合、Intent/Call/Event/Revision更新なし。 |
| record_material | 対象AttemptのK_iだけ解放。C_iと他Attemptの予約を維持。KEY_USEの永続化後に既存の素材取得を行う。 |
| abandon | 対象Attemptの残予算のみ解放。CLOSED、Revision、Event、Call、Resultを同一トランザクションで記録。 |
| status / replay / check_integrity | 既存記録を参照。容量不足だけを理由に冪等な再送や参照を拒否しない（DB自体が設定hard cap超過の場合は従来同様fail closed）。 |
| SQLITE_FULL / 途中例外 | 未コミット変更をrollback。過去のReceipt、Intent、Fencing、予約を維持。 |

### 予算の具体化

`growth = 4 + max(0, floor((bit_length(H)-9+2)/3))` pages/tree。KEY_USEはeventsとone_key_useの2 B-treeで `K=2*growth`、記録済みなら0。Abandonはattempts/active_lab/runs/events/callsと2索引/resultsと1索引の9 B-tree更新を見込み `C=9*growth+2*ceil((len(public_refs in bytes)+1024)/(page_size-64))`。1KiBは最大48文字のactor/lab、固定ID、revision/fence/state、JSON/record overheadを含む余裕。可変長の履歴Receiptは実際の永続参照の長さを用い、ページ分割/overflowを保守的に見積もる。通常の4KiBページ、1MiB quotaではgrowth=4、最大512MiBではgrowth=7。予算は実装・試験による保守的なサイジングであり、全SQLiteバージョン・ページ構造に対する数学的な最大増分証明ではない。将来のWorker/結果型/Schema追加時には予算を再評価する。予算を超える例外は安全側停止し、他Attemptの予約を侵食しない。

## DB、認可、互換性

Communication Schema1/8 tables/DDL/lock名/API/CLIを変更しない。既存Normal/Fault/Lifecycle DBの変更なし。復旧用の新しい永続表やプロセス内カウンタは作らず、INTENT/KEY_USEから毎回予約を復元する。通信OFF既定、private_export、管理者quiescence、冪等性、Fencing、秘密鍵素材の監査、非通信の意味を変更しない。旧dev1からは全ライター停止・バックアップ後に更新。同一DBの協調プロセスは同じFIX01と同一Limitsを使用すること（混在版・異なる設定の同時アクセスは対象外）。

旧版で既に P+reserve>H なら、読取り・既存Receiptは維持し、新規create/beginを拒否する。保護された復旧はhard cap以内で予約不足を減らす場合に限りbest effortで許容。予約の後付けができない満杯DBを自動拡張/削除/成功判定しない。容量上限引上げは修正手順ではない。必要なら停止・バックアップ・オフライン調査。物理ディスク枯渇、journal/WAL/FS全体の消費、I/O故障、敵対的同一OSユーザー、ネットワークFSは保証対象外。

## 検証と完了ゲート

`V050_WS01_REQUIRED_TESTS.json`（555+30）を保持し `V050_WS01_FIX01_REQUIRED_TESTS.json`（8）を追加。全593件必須。Linuxでは旧来のJunction 2件だけSKIP許容、Windowsは0 SKIP。新規テストは4 Labの実素材取得/満杯付近の復旧、通常受付停止と再送、実別process予約競合、Intent commit後強制終了と再起動、KEY_USE・失敗rollback、retry/fence、24KiB synthetic public_refsによるoverflowとSQLITE_FULL rollback、旧設定不足状態での読取り/新規拒否/明示復旧。旧版負対照の実行結果は外部EVIDENCE。旧5世代の互換性チェック、16実リンク、4環境Canonical ZIP比較を削らない。CI revision `COMMUNICATION_RECOVERY_CAPACITY_FIX01`、Artifact `x509lab-v0.5.0-ws01-fix01-validated-source`。CI合格後、固定SHAへのR2再レビュー・責任者承認。BC-01..05はEX-CM-001の公開前条件のまま。

> 後続のCI不合格対応は [WS-01-FIX01-CI01](V050_WS01_FIX01_CI01_ja.md) を参照。上記はdev2時点の実装契約とCI履歴。
