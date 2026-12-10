# v0.5.0.dev7 — WS-02C-FIX01 Durable Peer Stop & Probe Boundary

TEST ONLY / 開発候補。基準は WS-02C commit `9db152290ca26a298a106cbff270414b97b90f6b` tree `b2dea7fcf0e9724dc565ffdfe9bde24b99841d5a`、CI 48474484887、R2 REVIEW 004 (R2-WS02-006 High、007 Medium)。承認済みWS-00 v1.1.0、04_Data_Recovery.md、05_API_CLI_Security.md。CT-11..17の原契約を維持。正式工程承認・公開承認ではない。

## Stop永続化 (R2-WS02-006)
- 既存Schema1のcalls行をStop Intentとして先行commitする。actor/lab/keyの既存UNIQUE、canonical request hash、active attempt/fence、expected revision、KEY_USE、単発Peer Plan、未予約をBEGIN IMMEDIATE内で確認する。所有Gatewayのcontrol lock内でcommit成功後にのみWorkerへstop_requestedを通知する。DB transaction内で通信待ちしない。別操作が先にkey取得した場合409で副作用なし。
- 未確定Stopの同key再送はCM_UNKNOWN、異内容はCM_CONFLICT。自然終了とStopの競合は取得できた実結果を優先。正常停止/reap/lease/cleanupまたは確定済み自然終了を確認してから既存begin resultと予約済みstop resultを同一transactionで確定する。既存結果を改変しない。失敗時はUNKNOWN、明示quiescence後のabandonのみ。abandonは未確定Stop Intentを削除・偽造・成功扱いしない。古いkeyで新attemptは停止されない。所有Gateway限定、公開APIはWS-06。
- 単発Peerにのみ追加headroomを割り当てる。既存close予約にcalls表/2索引のページ増加予算と1KiB追加result/索引予算を加える。Stop予約commit時にcalls分を消費し、完了時に残りを消費、終了後は解除する。通常writerは予約を侵食しない。旧版から引き継いだ既に予約不足のDBではStopを副作用なく拒否し、従来の明示復旧を利用する。ページ予算は保守的実測設計、SQLite全状態の形式保証ではない。OS hard hang/物理disk枯渇は対象外。
- DDLは変更しない。旧dev6の完了Receiptを維持する。旧dev6は未確定Stopを認識しないため混在実行禁止、オフライン更新・バックアップ必須。旧版へのdowngradeは保証しない。

## Probe境界 (R2-WS02-007)
- Echoの固定長nonce、HTTPSの固定header/body照合直後にSSL pendingと非blocking 1-byte readで既に受信可能な余分なapplication dataを拒否。応答前に観測した余剰データはAPPLICATION/PROBE_REJECTED。上限・nonce・双方向認証rendezvousは維持。無制限drainや待機時間追加なし。TLSはストリームであるため未来のデータ不在を応答前に保証することはできない。
- TLS shutdownでOpenSSLが `APPLICATION_DATA_AFTER_CLOSE_NOTIFY` を報告した場合はSHUTDOWN/PROBE_REJECTED。証拠のないSSLエラーは従来どおりIO_FAILURE、UNKNOWN等で安全側。余剰データを観測した場合probe proofを記録しない。単発PeerのOBSERVEDは片側観測成立であり通信成功の意味ではない。旧v3 Receiptの再分類はしない。

## 検証
639必須IDを保持し11件追加。R2-WS02-006/007とCT-07/10/15/16の追加対応は `V050_WS02C_FIX01_REQUIRED_TESTS.json`。既存CT-11..17対応表不変。Ubuntu 648 PASS/2許容SKIP、Windows 650 PASS/0 SKIPが期待値。旧5世代互換、16実リンク、canonical ZIP全byte比較を維持。GitHub全5ジョブとR2再レビュー、責任者承認を要する。BC-01..05公開前条件維持。
