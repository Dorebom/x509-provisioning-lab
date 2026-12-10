# v0.5.0.dev4 — WS-02A Native TLS internal candidate

TEST ONLY / 開発候補。WS-01はCI run 48424919086、固定commit 98eebac488b86d114ac89e1cc3f5f14b2c308fc0、R2 REVIEW 002、2026-12-10責任者承認で完了。`V050_WS01_COMPLETION_APPROVAL.json`。WS-02着手許可を記録した。正式公開は未承認。

## 範囲と設計根拠

確認できた資料は WS-00承認JSON (rev 1.1.0)、WS-01契約、FIX01/CI01契約、R2 REVIEW 002の着手準備書。WS-00原設計ZIPの全文と正式WS-02作業チケットは取得できていない。以下は実装を進めるための部分候補であり、正式チケットの置換・全CT合格・工程完了ではない。P0 loopback、MQTT/隔離LAN P1、Fault/Lifecycle adapterはWS-04/05。公開REST/CLIは既存readiness/capabilitiesのみ、実行APIは後続。

## 内部処理

`CommunicationGateway.execute_native(scope,lab,run_id,Start(...),key)` は trusted Python internal entry。既存権限と機能ON、Lab照合、Normal固定Set、明示Root、Intent記録→KEY_USE監査→暗号化Leaf素材→別PythonプロセスのNative TLS→終了確認→永続結果。旧 `begin_intent` はIntentだけ記録する契約を維持。同一keyの結果は再送可能。未確定Intentは `CM_UNKNOWN`、自動再実行なし。管理者の明示復旧後のみ別key/previous_attempt/fenceで再試行。成功は両側の実TLS、明示ポリシー、固定ペイロード交換、TLS shutdown完了と構造化結果、正常な子プロセス終了をすべて要求する。SSLエラー文字列・鍵・パスワード・TLSセッションキーを結果に含めない。

- IPv4 127.0.0.1:0のみbind、接続先は取得したloopback listener。DNS/IPは接続先ではなくTLS reference identity。TLS 1.2/1.3をmin=maxで固定、TLS/mTLS、TLS echo/固定HTTPS GET /health。システム信頼ストア不使用、明示Rootのみ。Native hostname検証（CN fallback無効）、peer leaf一致、DNS/IP/URI SAN、digitalSignature KU、serverAuth/clientAuth EKU、non-CA。実OS時計。pinされた失効状態を事前拒否するが、CRL/OCSPや通信中の失効同期・仮想時計は未実装。
- Workerはstdinで暗号化素材とパスワードを受信。argv/環境にはパスワードを渡さない。環境をallowlist、keylog無効。信頼できるOSユーザーの一時ディレクトリに暗号化Leaf鍵と公開chainのみをexclusive create、OpenSSL load後bind前に削除。親がディレクトリ所有、子の終了時にもcleanup。Linux core dump無効。物理ストレージの消去保証・Windows crash dump・敵対的同一OSユーザーは対象外。
- Socket I/OとTLS handshake/shutdownは共通monotonic deadline 8秒、親subprocess timeout 12秒。プロセス生成そのものの厳密な時間上限はOS依存。異常exit/timeout/壊れた結果/cleanup不明はUNKNOWN。親の突然死では子が独自deadlineで終了する設計だが、親子の同時強制終了やsetup中の親死亡、暗号化一時ファイル残留まで自動回収する仕組みは未完成。オフラインでworker停止・一時ファイル確認後のみquiescenceを宣言すること。
- 現候補では既存communication初期化OS lockを実行とabandonで共有し、実workerをrepo全体で1件ずつ実行する。初期化も待機するため正式な複数Lab同時worker設計・親子間の生存監視は後続確認。DBの既存4 active/Lab1制約を維持。低レベルtrusted storeを直接操作する場合、協調ロック契約を迂回してはならない。
- Schema1 DDL維持。`calls.action=begin` に固定サイズのNativeResultを `results` として記録する新しい意味を追加。attempt/runをCLOSEDへ同一transactionで変更。過去のrun_steps UNKNOWNはIntent記録時の履歴markerで、実結果の正本はbegin receipt。旧dev3は新receiptを未対応としてfail-closed。更新は旧プロセスを全停止しDBバックアップ、混在不可。新receiptは<=1024 bytes、FIX01 close予約を再利用（abandonより少ないB-tree更新、実測確認、形式的最大保証ではない）。結果を保存できない場合もUNKNOWN。

## 受入範囲・残件

内部実TLSの8組合せ＋DUT/Peer反転・IP SAN、native信頼拒否、URI policy拒否、監査/フェンス、結果再送、容量境界、実worker crash・実子process timeoutとcleanup、keylog、権限を追加試験。CT-07/09/10の部分実装。親死亡・複数worker・全資源上限、実Windows/Ubuntu4環境と正式CT表との照合、負対照追加、R2/責任者承認は未完。v0.5.0正式公開前にBC-01..05対応。

## CI

従来598 ID + 12 ID = 610必須。許容SKIPは従来LinuxのWindows Junction 2件のみ。4環境の旧5世代互換・16実リンク・Canonical ZIP再現性を維持。revision `COMMUNICATION_NATIVE_TLS_WS02A`。最終Artifact `x509lab-v0.5.0-ws02a-validated-source` は候補の証跡でありWS-02完了承認ではない。

## 後続候補
R2指摘対応は [WS-02B](V050_WS02B_ja.md)。本書はdev4時点の履歴であり、WS-02完了承認ではない。
