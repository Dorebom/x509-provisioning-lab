# STD-CM-REVIEW — ChatGPTレビュー・Assessment・公開標準（承認済み）

## 確定方針と限界

ユーザー指定：これ以降GitHub Copilotのクレジットを消費するレビューを必須とせず、ChatGPTでレビューを実施する。Copilot追加レビューを自動要求しない。既存レビュー履歴は保持する。GitHub CIは従来どおり必須。人間の設計・公開責任者承認は別。ChatGPTが実装に関わったレビューは独立観点の技術評価であり、外部人間審査やGitHub `APPROVED` の代替ではない。D-CM07に基づき2026-12-09に責任者が旧外部人間独立審査必須ゲートの変更を承認。v0.5.0以降はR1/R2/R3 ChatGPT技術レビューとユーザー責任者承認を必須とする。外部審査は必要時に任意追加。

## 3段階レビュー

| Stage | 対象 | 実施方法・出口 |
|---|---|---|
| R1: implementation self-check | 各WSの仕様と差分 | 実装者側ChatGPT、差分・テスト・lint/Manifest・実ログ、失敗保持 |
| R2: ChatGPT Independent-view review | 固定base/head/tree・全変更差分・要求と試験 | 可能なら新規チャットで実装過程を前提にしないreview、まず仕様/コードから独自に指摘抽出、次に既存証跡照合。再現probe/負対照を実施、P0/High未解決ならHOLD |
| R3: Release assessment | main前の全開発差分・全P0・4環境・旧版互換 | R2と別工程で対象SHA固定、全証拠検証、承認者に報告。責任者承認/明示例外/残件を記録、main後/タグCI・公開資材照合 |

各レビュー入力：base/head/tree、spec revision、diff（binaryの要否明示）、追加/既存test inventory、全CI run/artifact hash、関連安全境界・変更判断、前回findings。ChatGPTにrepoのexact SHAを読ませ、PR差分だけで未変更依存の挙動を決めつけない。レビューを頼んだだけで合格にしない。未取得ファイル・時間/能力制約は評価範囲外と記録。

## Review checklist（最低限）

1. 仕様/受入意味と実コード一致。既存API/DB/認可/24 profiles/555 IDs/安全修正維持。
2. データ面/管理面分離、TLS信頼・identity・KU/EKU・clock、鍵の所有・秘密取扱い、fault素材の境界。
3. 状態遷移/冪等性/revision/fence、外部変更・再起動・実process競合/timeout、資源解放・path/link/I/O異常。
4. 試験oracleの妥当性：成功/失敗の段階、意図した拒否と通信失敗の区別、SKIP/結果欠落・native/policy/判定分離。負対照は修正前/故意に破壊した実装で本当に失敗することを確認。
5. CI証跡と対象SHA、実ZIP/Receipt/Manifest、過去必須IDを機械照合。差分/配布再現性と公開資材の秘密混入検査。
6. 重大指摘の根拠（コードpath:line/commit、再現条件、実測、影響、修正案）、重要度、担当WS、close証拠。未検証仮説は未確認。新規指摘0は確認範囲に限る。

| 判定 | 処理 |
|---|---|
| P0/High（安全・試験信頼性・データ破壊・互換破壊・認可） | HOLD、再現→修正→回帰→再評価 |
| P1/Medium | release blockerか影響と要求で判断。延期は責任者承認、期限・残存リスク |
| P2/Low | backlog、文書化。誤判定やセキュリティ境界を文書だけで免責しない |

## 記録テンプレート（GitHub PRのConversationに追記、権限不足時はMD保管しユーザー投稿）

- review_id / reviewer種別（ChatGPT self / independent-view / human） / 日時 / base/head/tree / spec SHA / CI run / artifact SHA
- 変更範囲と未確認範囲 / 検査・再現の結果 / Findings IDs / 残存制約
- verdict（GO/HOLD/条件付きGO） / 具体条件 / 責任者承認者・日時・対象SHA・例外ID

`review-findings-template.csv` を利用。旧レビューは修正済み証拠を添えてResolve、無断でDismissしない。ChatGPT連携で書込みが403の場合はPR本文/返信案と手順を渡し、実施済みと称さない。実装者が自分のPRを承認したと記録しない。

## Releaseゲート

固定source SHA、PR全差分をR3で評価し、新規P0なし・責任者承認を記録してからmerge/tag。mainの全5ジョブ、tree一致。注釈付きimmutable tag、タグCI全5ジョブ、main/tagのcanonical ZIP全バイト一致。署名なしは明記。公開Assetsはapproved mainから5点（SOURCE.zip / SOURCE_RECEIPT.json / matrix-validation.json / SOURCE_COMMIT.txt / SHA256SUMS）。Draft添付→再取得checksum→公開→再取得照合。既存タグを書換えない。旧BC-01..05完了または明示例外、MIT/著作権/秘密材料/報告経路・運用境界の承認。ChatGPTレビューの合格だけで公開承認にしない。

独立観点評価は自己評価と区別し、可能な限り別セッション・固定SHA・新規probeを使用。人的独立性や外部監査を保証するものではない。
