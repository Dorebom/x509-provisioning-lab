# v0.3.0 RC2 — Canonical Archive Verification Hardening

## ベースライン・目的

- RC1: main commit `22ce3a087ce2d5f99cd3fb4c3cafc95ebbc70a7b`、tree `7cef377438907d79fcfc6775908bf420212d7eeb`。
- RC1 source SHA-256: `027f6db1cfb685b649ba5c8d713df579aeaf2c6a4e1918f4a6bd4999748ea110`。
- RC1 CI: [47652038773](https://github.com/Dorebom/x509-provisioning-lab/actions/runs/47652038773)。[PR #1 review](https://github.com/Dorebom/x509-provisioning-lab/pull/1#discussion_r4816867194) 指摘への対応。
- ZIPメンバー外の先頭・末尾・内部隙間等は旧検証が見逃す可能性があった。ZIPの正規化と秘密材料検査が対象とする全バイトの範囲を一致させる。

## 設計・互換性

1. 入力ZIPを1回読み、同一バイトスナップショットから検証とSHA-256を実行する。
2. 従来の安全なメンバー名・順序・属性・Manifest完全一致・許可リスト・秘密材料検査を維持する。
3. 検証済みメンバーとManifestを `package_source.write_canonical_zip()` で再構築し、入力の全バイトと比較。不一致は `NONCANONICAL_ZIP_BYTES`、CLI終了コード2。
4. `canonical-stored-v1` の生成規則は変更しない。正規RC1もRC2検証器で検証可能。非canonicalモードは過去成果物の互換確認用であり、リリース承認には使用しない。
5. 実行時バージョン0.3.0、正常DB Schema 2、Fault DB Schema 1、24プロファイル、generator ID、API/CLI契約は変更しない。RC2は配布名と証跡で識別する。
6. ファイル全体をメモリに保持する。対象は信頼できる由来・適切なサイズのソースZIPであり、悪意ある巨大ZIPへのDoS耐性や配布元の真正性を保証しない。

## 受入条件

| ID | 条件 | 試験 |
|---|---|---|
| RC2-01 | 正規ZIPの検証・生成決定性を維持 | 既存WS-06 release tests |
| RC2-02 | ZIP先頭の余剰バイト拒否 | test_rc2_rejects_prepended_bytes |
| RC2-03 | ZIP末尾の余剰バイト拒否 | test_rc2_rejects_appended_bytes |
| RC2-04 | 中央ディレクトリ前の隙間拒否 | test_rc2_rejects_gap_before_central_directory |
| RC2-05 | local header差異拒否 | test_rc2_rejects_local_header_metadata_change |
| RC2-06 | central metadata差異拒否 | test_rc2_rejects_central_unchecked_metadata_change |
| RC2-07 | 検証とSHA-256が同一スナップショット | test_rc2_verifies_and_hashes_one_snapshot |
| RC2-08 | CLI異常時終了コード2 | test_rc2_cli_rejects_wrapped_archive |
| RC2-09 | RC1証跡や旧テスト件数の混入を拒否 | test_matrix_gate_rejects_mismatch_and_missing_evidence |
| RC2-10 | 既存回帰・4環境・再現性・Manifest一致 | run_integration_ci.py / check_release_matrix.py |

## Windowsでの検証

新規展開先から実行する。実ファイルSymlink作成権限、Git、OpenSSL CLI 3以上が必要。RC1の実行時成果物は別にバックアップし、Gitに含めない。

```powershell
py -3.13 -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -r requirements.txt
$env:Path = 'C:\Program Files\Git\usr\bin;' + $env:Path
$evidence = Join-Path $env:TEMP ('x509-ws06-rc2-' + [guid]::NewGuid().ToString('N'))
& $py scripts/run_integration_ci.py --require-real-symlinks --out-dir $evidence
Get-Content (Join-Path $evidence 'integration-ci.json') -Encoding UTF8
```

GitHub CIは Ubuntu/Windows × 3.11/3.13 の4ジョブに加え `reproducible-release` を確認する。`revision=RC2`、`work_package=WS-06`、283件以上、Windows skipなし、Ubuntuは既存Junction 2件のみskip、全環境同一archive identityが必須。RC2証跡は外部保存し、配布ZIPへの自己参照を避ける。独立Assessment、実旧版互換性証跡、最終レビューを完了するまで `RELEASE_CANDIDATE` とする。正式公開は別途承認する。
