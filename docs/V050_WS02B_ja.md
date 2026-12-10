# v0.5.0.dev5 — WS-02B Native TLS Safety & Completion candidate

TEST ONLY / 開発候補。WS-02A固定commit `71cd833d2521947f9f1948437d1934c156beb552`、tree `8b96d0578419ed8c2a4a243ec9188e749a475101`、CI run `48447326746` 全5ジョブ合格を適用元とする。WS-01承認は保持。R2 REVIEW 001の残件を対象とし、WS-02責任者承認は保留。正式公開・WS-03着手を承認しない。

## 対象要求と根拠

- 初期計画 `X509_Provisioning_Lab_Plan_v1.0.0(1).zip` の `08_TLS_mTLS_Test_Lab.md`・`14_Roadmap_and_Work_Packages.md`（draft）: 独立CA、明示Root、DUT/Peer両方向、名前/用途、通信断と実通信・ローカル検証の分離。これらとWS-00承認JSON rev1.1.0、WS-01/FIX01/CI01/WS-02A契約、R2 REVIEW 001を根拠とする。詳細設計 `X509_Communication_v0.5.0_WS00_v1.1.0.zip` は取得不可。正式CT表・全要求との一致は未証明。R2-WS02-005はOPEN。
- P0 loopback、TLS1.2/1.3・TLS/mTLS・Echo/HTTPSを維持。MQTT/隔離LAN P1、Fault/Lifecycle adapters、外部向け通信実行REST/CLI、シナリオ期待値比較は後続。BC-01..05は正式公開前条件。

## R2-WS02-001: native observation v2

`native_result.classification = "v2"` が新規実通信結果の識別子。`EndpointResult` はphase、outcome、versionを持つ。旧verdict名を維持するが意味を限定する。

| 判定 | 意味 |
|---|---|
| PASS | 両端COMPLETE/OK、指定TLS版、ポリシー、固定アプリ交換、shutdown完了 |
| FAIL | 少なくとも一端の明示的証明書検証拒否または明示ポリシー拒否、内部障害/timeoutなし |
| ERROR | 通信断/一般SSLエラー/内部例外/timeout等、証明書拒否又は通信成立を確定できない |

`SSLCertVerificationError` のHANDSHAKE時のみTLS_REJECTED。一般SSLErrorをIO_FAILUREに分離。実際の観測phaseとversionの整合を親・DBでも検証。拒否に伴う反対端EOF等は詳細として保持。ERRORは内部実行からCM_UNKNOWNを返し、IntentとKEY_USEを維持、begin結果を書かない（診断は固定enumのみ）。異常exitや壊れた出力、cleanup不明もUNKNOWN。自動再試行は禁止。PASS/FAILはシナリオ期待値に対する合否ではない。後続oracleはv2とEndpoint観測内容の両方を使う。クライアント証明書欠落など汎用TLS alertから正確な拒否理由を断定できない場合は保守的にERROR。

既存dev4のReceiptにはclassificationがない。そのまま履歴を保持・再送し、v2と見なさない（旧FAILに意図した拒否の意味を付与しない）。新規結果はv2以外を保存拒否。Schema1 DDLを維持。旧dev4との混在アクセス不可、更新前に全プロセス停止・DBと資材バックアップ・旧一時フォルダを人手点検する。新しいruntimeディレクトリ/結果を持つDBを旧dev4へダウングレードしない。

## R2-WS02-002/003: Worker lifetime and parallel dispatch

`communication-repository/native-runtime/slot-0..3` の固定4スロットを使用。初期化OSロックは割当て/復旧調停のみ。DBの最大4 active・Lab1制約は変更しない。各slotの永続空`owner.lock`（親）と`worker.lock`（子）は削除・置換しない。両者OSロック、PID単独識別なし。`owner.json`はLab, Run, Attempt, Fence, nonceのみ（秘密なし）でDBの不変Attemptに照合。`owner.pending`からatomic rename。子はworker.lock取得とnonce一致後のみ、framed stdinから暗号化Leaf/公開chainとパスワードを取得。遅延起動した旧子はnonce不一致で停止。親はslot owner leaseを結果commitまで保持。新しい実行のslot確保に失敗した場合も安全側UNKNOWN/CM_LIMIT、明示復旧が必要。

```mermaid
sequenceDiagram
 participant P as Supervisor
 participant D as DB + init lock
 participant W as Worker
 P->>D: Begin intent + assign slot/nonce
 P->>D: KEY_USE audit
 P->>W: spawn; framed stdin
 W->>W: worker lease + owner nonce check
 W->>W: native loopback TLS + cleanup
 W-->>P: bounded observation; exit
 P->>D: validated terminal receipt
 Note over P,D: release supervisor lease
```

stdinは親の生存チャネルとして維持。子はフレーム取得後のEOFで強制終了し、独立watchdogも12秒で終了する。親は起動したPopenのみをkill/reap。親の強制終了や親子の連続喪失で残った暗号化一時資材は、次回Gateway起動時または明示復旧/再割当て時に、親子両lease取得・owner照合・既知ファイル全体の型/リンク数/サイズ検査後に回収する。メタデータは材料削除後に削除。稼働中Workerのabandon拒否。起動時回収はDBのUNKNOWNを自動的にCLOSEDにしない。管理者の明示復旧・新Fenceによる再試行が必要。既知ファイル以外、リンク/ハードリンク/reparse、所有不一致・I/O異常は保全して停止。

固定スロットはリポジトリ内（同一信頼OSユーザー、local FS）。任意のtempパスや外部パスを指定しない。正常時は暗号化鍵/chainをbind前に削除、slot/lease/owner履歴は残り、次の回収/割当て時にowner履歴を消去。OSロックを取得できない場合は絶対に回収しない。単独trusted診断用`run_native`の一時スロットにはリポジトリ再起動回収契約なし。

## R2-WS02-004: 資源と期限

- raw material合計16MiB、パスワード最大1024bytes（OpenSSLロード用の候補上限）、framed payload最大24MiB、stdout 2048bytes（読取り最大2049でoverflow検出）。出力全量の無制限captureを廃止。鍵/パスワードはargv/envに置かない。子プロセスの環境allowlist・keylog無効、Linux core dump無効を維持。TLS IO共通monotonic deadline 8秒、子watchdog12秒、親期限12秒（kill/reap/pipe joinは別途有界試行）。Workerを起動する前のDB/OS lock待機、PKI素材準備、OSのprocess生成/停止時間にはこの12秒を適用しない。
- 既存FIX01の復旧ページ予約を再利用。4つの実Workerが待機し通常書込みがsoft capに達した条件でも、全NativeResultのcommitが可能か試験する。
- Windows Job Object/ Linux PDEATHSIG によるOS固有の強制封じ込めは追加していない。cooperative worker + EOF監視 + watchdog + OS leaseによる方式を選択。GILを保持したネイティブハング、カーネルI/O停止、強制kill不能・電源断/物理ディスク枯渇、同一OSユーザー敵対、ネットワークFSは保証対象外。生存が確認できない場合はleaseを回収せずUNKNOWNで保全し、オフライン点検を要求する。OSレベルのメモリRSS・CPU時間のハードquotaではない。Windows固有クラッシュダンプ・記憶媒体の完全消去保証なし。

## 必須回帰・完了ゲート

既存610テストIDを維持し、`V050_WS02B_REQUIRED_TESTS.json`の13件を追加（計623）。旧12 nativeテストの子プロセス注入fixtureのみframed/bounded経路へ更新、判定の緩和なし。Linuxのみ既存Junction2件SKIP、Windows 0 SKIP。負対照: post-handshake内部例外・pre-certificate EOF・不正結果・legacy新規Receipt拒否、実親強制終了/親子喪失、遅延nonce、owner照合、hardlink/未知ファイル、4実Worker同時・5番目/同一Lab拒否、1MiB soft limit・4実Worker結果保存、出力超過/入力超過。16実リンク、旧5世代互換性、Canonical ZIP/4環境再現性を保持。

CI revision `COMMUNICATION_NATIVE_TLS_WS02B`、Artifact `x509lab-v0.5.0-ws02b-validated-source`。ローカル/CI成功はWS-02B候補の技術証跡であり、R2再レビュー、正式WS-00詳細設計/CT照合、責任者承認を代替しない。
