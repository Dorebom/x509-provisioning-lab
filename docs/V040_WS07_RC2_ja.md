# v0.4.0 RC2 — Lifecycle Safety & Scenario Integrity Hardening

TEST ONLY / RELEASE_CANDIDATE。Runtime `0.4.0rc2` (PEP 440)。正式公開承認ではない。

## 固定ベースライン

RC1 commit `078894de76363638ae5cb58ba25cbc69292edbed`、tree `b342a35fb23e4e1bc5e032a1112dd5e70f1f6674`、canonical ZIP SHA-256 `bd5a502cf6e40dbe3c3985f1d20b38afac431f994e9be95d55691a3f84dde4e6`。CI [48179538720](https://github.com/Dorebom/x509-provisioning-lab/actions/runs/48179538720) 全5ジョブ合格。RC1追加レビューのIA-R01〜03をP0修正対象とする。既存RC1の技術試験合格は正式公開許可ではない。

## IA-R01: 全世代SPKI漏洩評価

Normal DBの同一読取りトランザクションで、Lab内で記録済みのkey-compromise/ca-compromise失効から実証明書のSPKI SHA-256集合を求める。対象・世代・評価時刻を問わず同じSPKIに `key_compromised: true` を付加する。Leafの固定中間CAとRootも対象。非影響の証明書にはsnapshotの追加フィールドを付けず、既存の正常pinのハッシュを保持する。影響を受けるpinは変更検出される。`validity` に集約 `key_compromised` を返し、期限・時刻・記録失効と漏洩を区別する。漏洩鍵はVALIDとしない。直接失効や時刻不可信が優先表示される場合も漏洩フラグは残る。

登録・acknowledge・候補選択・発行元選択は安全性を再検証する。通常更新は漏洩で拒否し、管理者のfresh-key recoveryは維持する。過去の同じ冪等性キーへの応答は歴史的Receiptであって、現在の安全性や新たな適用許可ではない。Normal DBに暗黙の追加失効を書かない。通常のsuperseded失効、同じLabの無関係鍵の漏洩、別Labの漏洩を共有鍵漏洩とは扱わない。実旧版の非影響snapshotは変更不要。影響を受けた旧版進行中操作は、新しい観測hashが一致しないため安全側で停止する場合がある。

## IA-R02: 疑似時計と模擬機器変更

`SimulatedTransport.deliver` のBEGIN IMMEDIATE内でop/fence/deviceの検査に加え、固定された時計rowのtrusted・revision・評価時刻を再照合してからUPDATEする。別接続の時計変更が先にcommitした場合は副作用なし。既に効果がcommitした後の時計変更は遡及的に取り消さない。適用、rollback、rollback-pendingの共通経路。観測ではfence消費を継続し、時刻不可信時は成功確定しない。中間CAのローカル選択は従来の最終CASを維持。Normal DBとLifecycle DBの完全な分散原子性や実機の適用は保証しない。実時刻の証明書検証は既存の直前検証と事後観測で行う。

## IA-R03: シナリオの事後整合性

Stepの期待値比較だけではPASSにしない。実行直前の対象・時計・操作revision・発行用CAのpinを検査し、対象イベントのcursorを取得してStep intentを記録する。同期実行コンテキスト内の対象イベントをLifecycle write transactionが実際にcommitした後に収集する。別プロセス/別スレッドのイベントは収集しない。イベントseqは不変。rollbackで再利用されるseqはcommitされていないので収集しない。

事後は操作に応じたポインタ変化を制約する。status/clock/拒否済み操作は対象の永続状態が不変、clockは指定値による厳密な1回の進行、renew/retryのlatest変化はSTAGED Receiptによる発行IDのみ、apply/rollback等は現在のop/effectのfrom/to/fenceに対応したポインタ変化を許容。Normal read transactionで旧参照を含む前後snapshotおよび関連issuerの固定参照を検査する。Lifecycleの結果保存write transactionで対象・時計・操作・issuerを再CASし、cursor以降の対象イベント集合が当該Stepのcommit集合と一致すること、関連op/actor、new opの冪等性bindingを検証する。帰属不能な変化は期待値と一致しても `UNKNOWN`、`actual.integrity_error=LC_SCENARIO_DRIFT`、次のpinなし、後続NOT_RUN。過去のReceiptは変更しない。正常な異常系（意図した時計進行、模擬通信障害、UNKNOWNからの明示的な再照合など）は既存どおり評価可能。

シナリオ観測と報告の線形化境界は別々のDB transactionであるため、最後のNormal snapshot読取り後の外部Normal変更を原子的に排除するものではない。外部writerのある実運用向け排他・完全な分散トランザクション・実機の鍵所有は対象外。隔離試験Labを使用し、必要なら次の操作で再照合する。中断したStepの帰属情報を推測してPASSにはしない。OSユーザーがDBを直接改ざんできる環境の防御は保証外。

## 追加修正: Fault Store補助ファイル競合

RC2の初回529件回帰試験で、既存Fault Storeの並行冪等性試験が `FAULT_ARTIFACT_CORRUPT` で失敗した。Lifecycle WS-06 FIX01と同じ種類のexists/lstat間のジャーナル消失競合。Fault Storeの補助ファイルを単一lstatで評価し、補助ファイルのFileNotFoundErrorだけを許容する。実DB/実成果物の欠落、リンク（dangling含む）、Reparse、ハードリンク、非通常ファイル、その他のI/O異常の拒否を維持。追加3テスト・実リンク3項目を必須化。Normal Storeの既存check_pathは単一lstatで、同じexists/lstatパターンを持たない。DB schemaは変更しない。

## DB・互換性・CI

Normal/Fault/Lifecycle DB schema 2/1/5維持。DB migration不要（旧Lifecycle 1〜4からの既存migrationは維持）。RC1の506必須IDすべてを維持し、新規26件を追加、累積532件。Windows 532 PASS、Ubuntu 530 PASS・予定Junction 2 SKIPが期待値。2つの既存漏洩関連テストは、RC1で成功させていたacknowledgeを安全な拒否に変更する意図的な期待値修正。新規の外部CSR再利用拒否試験でNormal発行境界の漏洩防御を維持する。既存RC1のテストIDは削除しない。全50受入マッピングと実旧版互換性ゲートを維持。

`RELEASE_ASSESSMENT_RC2`、`WS07_RC2`、`x509lab-v0.4.0-rc2-validated-source`。旧RC1のCI証跡は流用不可。Windows 1200秒/Linux 600秒/旧版互換性300秒/CI job30分を維持。Manifestとcanonical-stored-v1の完全一致、実4環境比較、source_commit、個別試験合否を必須とする。

ローカル検証は `scripts/run_integration_ci.py --require-real-symlinks --out-dir OUT --baseline-v030 V030_ROOT --baseline-ws05 WS05_ROOT`。GitHub CIは固定コミットから旧版を展開し、実checkout SHAを照合する。RC2を適用するbranchは `release/v0.4.0-rc2`。正式化はRC2全CI・独立再レビュー・設計責任者承認・G03残件の完了/明示例外承認後。タグ作成・mainマージ・公開は別工程。RC1ガイドのR07-01〜07の条件を緩和しない。依存関係網羅監査・実機試験・P1 native TLS/P2一括管理は今回対象外。
