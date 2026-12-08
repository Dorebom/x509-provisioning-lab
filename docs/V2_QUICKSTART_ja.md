# v0.2.2 クイックスタート — Multi-CA & Certificate Issuance API

## v0.3.0から利用する場合

正常系の操作は従来どおり。`--version` と `/api/v1/health` は0.3.0。異常生成は既定無効。[WS-04操作マニュアル](V030_WS04_ja.md)と[正式版ガイド](V030_FINAL_RELEASE_ja.md)を参照。以下のv0.2.2説明は互換操作として維持。


本機能は実デバイスの開発ラボ専用です。実運用CAやインターネット公開には使用しないでください。

## 1. インストール（Windows PowerShell）

展開した `x509-provisioning-lab` ディレクトリで実行します。

```powershell
py -3.13 -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -r requirements.txt
& $py run_tests.py
```

Python 3.11以上を対象としています。実際に実行した環境は [v0.2.2テスト報告](V022_TEST_REPORT_ja.md) を参照してください。

既存v0.2.xから更新する場合は、先にサーバを停止し、[更新手順・正常SANの変更点](V022_NORMAL_PROFILE_ja.md)に従ってローカルバックアップを取得してください。

## 2. ローカルの秘密情報を設定する

以下を開発専用のPowerShellで実行し、任意のテスト用パスフレーズを入力します。CA・中間CA・Leafのパスフレーズは別々の12 UTF-8バイト以上、APIトークンは32～4096文字の印字可能ASCII（空白なし）とします。

```powershell
function Read-LabSecret([string]$prompt) {
    $s = Read-Host $prompt -AsSecureString
    return [System.Net.NetworkCredential]::new('', $s).Password
}
$env:X509LAB_ROOT_CA_PASSPHRASE = Read-LabSecret 'Test Root CA passphrase'
$env:X509LAB_INTERMEDIATE_CA_PASSPHRASE = Read-LabSecret 'Test intermediate CA passphrase'
$env:X509LAB_SUBJECT_PASSPHRASE = Read-LabSecret 'Test Leaf passphrase'
$env:X509LAB_API_TOKEN = Read-LabSecret 'Test API token (32+ ASCII characters)'
```

トークンを新たに作る場合は `& $py -c "import secrets; print(secrets.token_urlsafe(32))"` を使用できます。再起動時も同じ秘密情報が必要です。環境変数はラボ専用の簡易的な方式であり、OSのプロセス調査等から読み取られる可能性があります。値をファイルや履歴、Git、スクリーンショットに記録しないでください。

## 3. REST APIサーバ起動

```powershell
& $py run_server.py
```

- API: `http://127.0.0.1:8000/api/v1`
- Swagger UI: `http://127.0.0.1:8000/docs`
- OpenAPI: `http://127.0.0.1:8000/openapi.json`

Swagger UIの標準JavaScript/CSSはCDNから取得します。完全オフライン環境ではOpenAPI JSON、PowerShellまたはPython HTTPクライアントを使用してください。専用Web GUIは未実装です。

Swagger UIでは **Authorize** にAPIトークンを入力します（Bearer接頭辞はUIが付加）。`GET /health`（プロセス生存確認）と `GET /ready`（DB・成果物整合性確認）は認証不要です。`/ready` は異常時HTTP 503を返します。それ以外の業務APIはトークンが必要です。

## 4. 共通Root CA・中間CA-A/B・DUT/Peerを発行

サーバを実行するターミナルとは別のPowerShellで操作します。同じ `$py` と `$env:X509LAB_API_TOKEN` を設定してください。

```powershell
$base = 'http://127.0.0.1:8000/api/v1'
$headers = @{ Authorization = "Bearer $env:X509LAB_API_TOKEN" }
function Post-Lab([string]$path, [hashtable]$body) {
    Invoke-RestMethod -Method Post -Uri "$base$path" `
        -Headers $headers -ContentType 'application/json' `
        -Body ($body | ConvertTo-Json -Depth 10 -Compress)
}
$lab = 'lab01'  # 未作成のラボIDを指定
Post-Lab '/labs' @{ lab_id = $lab; hierarchy = 'intermediate' }
Post-Lab "/labs/$lab/root-ca" @{ name = 'Lab Root CA' }
Post-Lab "/labs/$lab/issuers" @{ issuer_id = 'device-ca'; validity_seconds = 86400 }
Post-Lab "/labs/$lab/issuers" @{ issuer_id = 'peer-ca'; validity_seconds = 86400 }
$dut = Post-Lab "/labs/$lab/certificate-sets" @{
    subject_id = 'device-001'; issuer_id = 'device-ca'; kind = 'dut'
    role = 'client'; key_source = 'generate'; validity_seconds = 300
    san = @(@{ type = 'URI'; value = 'urn:lab:device:001' })
}
$peer = Post-Lab "/labs/$lab/certificate-sets" @{
    subject_id = 'peer-001'; issuer_id = 'peer-ca'; kind = 'peer'
    role = 'server'; key_source = 'generate'; validity_seconds = 600
    san = @(@{ type = 'DNS'; value = 'peer.lab.test' })
}
$dut.root_fingerprint_sha256 -eq $peer.root_fingerprint_sha256
$dut.issuer_fingerprint_sha256 -ne $peer.issuer_fingerprint_sha256
```

最後の2式が `True` なら共通Root CA・別中間CAの条件を満たします。実際のPeer接続先DNS名/IPにSANを合わせてください。通常発行ではCAの期限が上限になります。5分、10分の短寿命例です。初期接続確認ではより長くすることもできます。

## 5. 証明書セットを取得する

公開証明書だけのZIP:

```powershell
$did = $dut.certificate_set_id
$pid = $peer.certificate_set_id
New-Item -ItemType Directory -Force .\artifacts\exports | Out-Null
Invoke-WebRequest -Uri "$base/certificate-sets/$did/bundle" -Headers $headers `
    -OutFile .\artifacts\exports\device-public.zip
```

ラボで生成したLeaf秘密鍵を含める場合は、認可された専用POSTを使用します。Root CA・中間CA秘密鍵は出力されません。

```powershell
$body = @{ format = 'pem'; include_private_key = $true; key_encryption = 'encrypted' } | ConvertTo-Json
Invoke-WebRequest -Method Post -Uri "$base/certificate-sets/$did/export" `
    -Headers $headers -ContentType 'application/json' -Body $body `
    -OutFile .\artifacts\exports\device-with-key.zip
Invoke-WebRequest -Method Post -Uri "$base/certificate-sets/$pid/export" `
    -Headers $headers -ContentType 'application/json' -Body $body `
    -OutFile .\artifacts\exports\peer-with-key.zip
```

エクスポートの `leaf.key.pem` は `X509LAB_SUBJECT_PASSPHRASE` で暗号化されたPKCS#8です。実機が暗号化PKCS#8に未対応の場合、ラボ内でのみ明示的に `key_encryption='unencrypted'` を選択できます。非暗号化鍵付きZIPは特に厳格に管理してください。DER ZIPでは個別のDER証明書/CSR/鍵を出力し、連結PEMファイルは含めません。

実機には `leaf.cert.pem`、`leaf.key.pem`（外部CSR方式なら実機内の鍵）、`intermediate.cert.pem` と `root.cert.pem` を適切に配置します。TLS実装が連結PEMを要求する場合は `certificate-chain.pem` を自身の証明書チェーンとして使用します。Root CAを信頼アンカーとして別に指定し、相手からLeaf+中間CAを受け取って検証します。共通RootはOS全体の信頼ストアには登録しないでください。

## 6. 更新・検証

```powershell
Post-Lab "/certificate-sets/$did/verify" @{}
$dut2 = Post-Lab "/certificate-sets/$did/renew" @{ key_mode = 'new'; validity_seconds = 300 }
$dut2.generation
# 中間CAの新しい世代を発行（Root鍵が使用可能な状態で実施）
Post-Lab "/labs/$lab/issuers/device-ca/renew" @{ key_mode = 'new' }
$dut3 = Post-Lab "/certificate-sets/$($dut2.certificate_set_id)/renew" @{ key_mode = 'reuse' }
```

Leaf更新は最新世代に対して行い、古いセットは不変です。CA更新後のLeaf更新は既定で最新CA世代を選びます。旧Leafは元の中間CA世代に固定され、旧チェーンも期限・失効条件が正常なら検証できます。ルート秘密鍵が不要な通常Leaf発行だけを行う場合、サーバを停止し `Remove-Item Env:X509LAB_ROOT_CA_PASSPHRASE` の後で再起動してください。Root生成・中間CA発行はその状態では失敗します。

## 7. 外部CSR

実デバイス側で鍵とCSRを生成し、CSRのPEM文字列またはDERをBase64でAPIに送ります。

```powershell
$csr = Get-Content .\device-request.pem -Raw
$result = Post-Lab "/labs/$lab/certificate-sets" @{
    subject_id = 'device-external'; issuer_id = 'device-ca'
    kind = 'dut'; role = 'client'; key_source = 'csr'; csr_pem = $csr
    san = @(@{ type = 'URI'; value = 'urn:lab:device:external' })
    validity_seconds = 3600
}
```

この例ではCSRのCNを `device-external` とし、CSR内にSANがあれば指定SANと一致させます。CSRのCN/O/OU、署名、P-256鍵、許可された拡張を検証します。外部CSRからは秘密鍵を出力できません。外部鍵のPoPを取得済みと誤認しないよう `verify` は `EXTERNAL_KEY_NOT_AVAILABLE` を返します（CSR署名と証明書公開鍵の一致は検証済み）。

## 8. 新旧CLI

新CLIはAPIと同じ入力モデルを使用します。JSONはファイルに保存して指定します。

```powershell
& $py run_x509lab_v2.py labs
& $py run_x509lab_v2.py issuers --lab lab01
& $py run_x509lab_v2.py sets --lab lab01
& $py run_x509lab_v2.py verify --id $did
& $py run_x509lab_v2.py export --id $did --out dut-public.zip
& $py run_x509lab_v2.py --help
```

既存の `run_x509lab.py demo --root legacy-demo` などは従来のdirectプロファイルを維持します。v2ラボは `artifacts/v2-repository` で独立管理されます。旧CLIで `v2-repository` や `exports` をラボ名に使用しないでください。自動移行は行いません。

## 9. LAN接続時

サーバ用TLS証明書（APIサーバの接続先DNS/IPに合致するもの）を別途用意し、APIクライアントにその信頼アンカーを設定してください。APIサーバの証明書と、試験対象のmTLS用証明書は別の信頼境界です。

```powershell
& $py run_server.py --host 192.168.10.10 --allow-lan `
    --tls-cert .\artifacts\api-server-chain.pem --tls-key .\artifacts\api-server.key.pem
```

アドレスは自分のラボPCのIPに変更してください。非loopbackの場合、`--allow-lan` とTLS証明書/鍵の両方が必須です。ファイアウォールで試験ネットワークのみに制限し、HTTPS証明書検証を無効化しないでください。LAN上のTLS実通信は今回の実行環境では未検証です。

## 10. 保管・終了

Ctrl+Cでサーバ停止後、必要なら環境変数を消去してください。

```powershell
Remove-Item Env:X509LAB_ROOT_CA_PASSPHRASE, Env:X509LAB_INTERMEDIATE_CA_PASSPHRASE, Env:X509LAB_SUBJECT_PASSPHRASE, Env:X509LAB_API_TOKEN -ErrorAction SilentlyContinue
```

DBと証明書を同一タイミングでバックアップするため、バックアップ中はCLI/APIの処理を止めてください。生成済み証明書や鍵、DB、export ZIPは配布・Git登録しないでください。
