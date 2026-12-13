# 05. 非對稱加密、數位簽章與公鑰管理 — OpenAPI（Swagger UI）測試情境手冊

> **測試入口**：`http://localhost:8080/swagger-ui.html` → 展開 **`05. Asymmetric Crypto & Signing`**  
> **對應控制器**：[AsymmetricCryptoController.java](../../src/main/java/com/kms/module/presentation/controller/AsymmetricCryptoController.java)  
> **測試目標**：透過 OpenAPI / Swagger UI 測試「私鑰不離開金庫」的數位簽章、本地 Caffeine 公鑰快取高速驗章、標準 X.509 PEM/DER 公鑰匯出與 RSA-OAEP 非對稱私鑰解密。

---

## 0. 白話說明：這組 API 到底是在幹嘛的？

模組 03／04 的「對稱加密」像是**同一把鑰匙同時用來鎖門和開門**；而模組 05 的「非對稱加密與數位簽章」則是**一對成雙成對的「公鑰（可以公開發給全世界）」＋「私鑰（永遠鎖在銀行金庫裡，誰也拿不到）」**：

| API 動作 | 白話比喻 | 真實世界什麼時候會用到？ |
| :--- | :--- | :--- |
| **`POST /asymmetric/sign`** | 用公司印鑑（私鑰）蓋防偽鋼印 | 認證中心簽發 **JWT / OIDC Token**、發送 **Webhook 通知**、替電子合約／電子發票加上防否認數位簽章（支援 `ED25519`、`EC_P256_SHA256`、`RSA_PSS_2048_SHA256`）。 |
| **`GET /asymmetric/public-key`** | 公開印鑑樣本（標準 X.509 PEM 公鑰） | 把公鑰發布給外部合作夥伴、API Gateway 或 OpenSSL／JWT 驗證器，讓外部系統可以獨立驗章，或讓外部客戶端用 RSA 公鑰加密資料送回來。 |
| **`POST /asymmetric/verify`** | 拿本地快取的印鑑樣本高速核對真偽 | API Gateway 或各微服務每秒驗證上萬張 JWT／Webhook 簽章：**第一次把公鑰快取進本機 Caffeine 記憶體，之後全部在 JVM 本地驗章**，完全不會把流量打爆 OpenBao！ |
| **`POST /asymmetric/decrypt`** | 打開外部寄來的上鎖信箱（RSA-OAEP 私鑰解密） | 合作夥伴先拿你的 RSA 公鑰把敏感金鑰或個資加密後寄回來，由後端交給 OpenBao 裡面的私鑰解開。 |

---

## 1. 測試前準備與端點總覽

* **必要前置條件**：
  1. 至 **`01. Vault & Seal (Barrier)`** 確認金庫狀態為 `UNSEALED`：
     * 查詢狀態：`GET /api/v1/kms/barrier/status`（無 Request Body，預期 `status = "UNSEALED"`）
     * 若尚未初始化（`UNINITIALIZED`），先呼叫 `POST /api/v1/kms/barrier/initialize`：
       ```json
       {
         "secretShares": 5,
         "secretThreshold": 3
       }
       ```
     * 若處於封存狀態（`SEALED`），逐份提交分片呼叫 `POST /api/v1/kms/barrier/unseal`（達門檻後轉為 `UNSEALED`）：
       ```json
       {
         "keyShare": "<YOUR_UNSEAL_SHARE>"
       }
       ```
  2. 至 **`02. Key Lifecycle & BYOK`** 呼叫 `POST /api/v1/kms/keys` 建立以下測試金鑰（`protectionLevel` 預設為 `"SOFTWARE"`、`deletionAllowed` 預設為 `false`）：
     * **簽章金鑰（情境一、二與 `ASY-NEG-01`/`03`/`05` 用）**：
       ```json
       {
         "keyRef": "keys/jwt-ed25519",
         "purpose": "ASYMMETRIC_SIGN",
         "algorithm": "ED25519",
         "protectionLevel": "SOFTWARE",
         "deletionAllowed": false
       }
       ```
     * **解密金鑰（`ASY-NEG-04` 與 RSA-OAEP 解密測試用）**：
       ```json
       {
         "keyRef": "keys/partner-rsa-oaep",
         "purpose": "ASYMMETRIC_DECRYPT",
         "algorithm": "RSA_OAEP_2048_SHA256",
         "protectionLevel": "SOFTWARE",
         "deletionAllowed": false
       }
       ```
     * **對稱金鑰（`ASY-NEG-02` 跨用途防呆驗證用；若於模組 02/03 已建立可略過）**：
       ```json
       {
         "keyRef": "keys/orders-payment-kek",
         "purpose": "ENCRYPT_DECRYPT",
         "algorithm": "AES_256_GCM",
         "protectionLevel": "SOFTWARE",
         "deletionAllowed": false
       }
       ```
* **常用測試 Base64 資料速查**：
  * `"webhook-event-2026"` → `"d2ViaG9vay1ldmVudC0yMDI2"`
  * `"tampered-event-2026"` → `"dGFtcGVyZWQtZXZlbnQtMjAyNg=="`
* **Swagger UI 端點清單**：
  1. `POST /api/v1/kms/asymmetric/sign` — 非對稱數位簽章
  2. `GET /api/v1/kms/asymmetric/public-key?keyRef=...` — 匯出標準 X.509 PEM/DER 公鑰
  3. `POST /api/v1/kms/asymmetric/verify` — 公鑰快取高速驗章
  4. `POST /api/v1/kms/asymmetric/decrypt` — RSA-OAEP 非對稱私鑰解密

---

## 情境一：JWT / Webhook 數位簽章、公鑰匯出與本地快取高速驗章（主流程）

> **實際應用情境**：認證服務用 `keys/jwt-ed25519`（私鑰留於 OpenBao）對一筆訊息簽章，接著匯出標準 X.509 PEM 公鑰，最後模擬 API Gateway 進行驗章並觀察本地公鑰快取命中（`publicKeyCacheHit = true`）。

### Step 1：執行數位簽章
* **API**：`POST /api/v1/kms/asymmetric/sign`
* **Request Body**：
```json
{
  "keyRef": "keys/jwt-ed25519",
  "dataBase64": "d2ViaG9vay1ldmVudC0yMDI2",
  "prehashed": false
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "signatureBase64": "<SIGNATURE_B64>",
  "keyRef": "keys/jwt-ed25519",
  "keyVersion": 1,
  "algorithm": "ED25519",
  "providerId": "openbao"
}
```
* **驗證重點**：記下 `<SIGNATURE_B64>` 與 `keyVersion = 1`。

### Step 2：匯出標準 X.509 PEM 與 DER 公鑰
* **API**：`GET /api/v1/kms/asymmetric/public-key?keyRef=keys/jwt-ed25519/versions/1`
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "keyRef": "keys/jwt-ed25519",
  "keyVersion": 1,
  "algorithm": "ED25519",
  "purpose": "ASYMMETRIC_SIGN",
  "pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
  "derBase64": "<44_BYTE_X509_DER_B64>",
  "providerId": "openbao",
  "cacheHit": false
}
```
* **驗證重點**：即使是 OpenBao 原始回傳 32-byte 的 Ed25519 公鑰，此端點已自動正規化為標準 `-----BEGIN PUBLIC KEY-----` X.509 PEM，可直接交由 OpenSSL / Nimbus JOSE 獨立驗章；同時已回填進本地 Caffeine 公鑰快取。

### Step 3：呼叫 `/verify` 驗證簽章（觀察立刻命中本地公鑰快取）
* **API**：`POST /api/v1/kms/asymmetric/verify`
* **Request Body**：
```json
{
  "keyRef": "keys/jwt-ed25519/versions/1",
  "dataBase64": "d2ViaG9vay1ldmVudC0yMDI2",
  "signatureBase64": "<SIGNATURE_B64>",
  "prehashed": false
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "valid": true,
  "keyRef": "keys/jwt-ed25519",
  "keyVersion": 1,
  "algorithm": "ED25519",
  "providerId": "openbao",
  "publicKeyCacheHit": true
}
```
* **驗證重點**：`valid = true` 且 **`publicKeyCacheHit = true`**（零遠端 OpenBao 請求，純 JVM 本地微秒驗章）。

### Step 4：篡改訊息後驗章（預期回傳 `valid = false`）
* **API**：`POST /api/v1/kms/asymmetric/verify`
* **Request Body**：將 `dataBase64` 改為 `"dGFtcGVyZWQtZXZlbnQtMjAyNg=="`（`"tampered-event-2026"`）
* **預期 HTTP 狀態碼**：`200 OK`，**`valid = false`**。

---

## 情境二：版本輪換與停用舊版公鑰（跨模組快取聯動失效）

> **實際應用情境**：懷疑 v1 簽章金鑰有風險，先在模組 02 輪換出 v2 並把 `minDecryptionVersion` 調高到 `2` 廢止 v1。驗證本地 Caffeine 公鑰快取會**同步立即失效**，不再放行已廢止之 v1 驗章。

1. 呼叫模組 02 `POST /api/v1/kms/keys/rotate`（`keys/jwt-ed25519`）→ 升至 `v2`。
2. 呼叫模組 02 `PUT /api/v1/kms/keys/version-policy`（`{ "keyRef": "keys/jwt-ed25519", "minDecryptionVersion": 2 }`）。
3. 再次以 `keys/jwt-ed25519/versions/1` 呼叫 `POST /api/v1/kms/asymmetric/verify`。
4. **預期 HTTP 狀態碼**：`409 Conflict`，`errorCode = "KEY_VERSION_UNUSABLE"`（確認快取已被聯動清除，不會拿過期快取繼續放行）。

---

## 情境三：異常與邊界條件測試清單（Negative Scenarios）

| 編號 | 測試情境 | 呼叫 API 與測試資料 | 預期 HTTP 狀態碼 | 預期 `errorCode` / `retryable` |
| :--- | :--- | :--- | :---: | :--- |
| **ASY-NEG-01** | 拿簽章金鑰（`ASYMMETRIC_SIGN`）呼叫 `/asymmetric/decrypt` | `POST /api/v1/kms/asymmetric/decrypt`<br>`keyRef: "keys/jwt-ed25519"` | `400 Bad Request` | `PURPOSE_MISMATCH`<br>`retryable: false` |
| **ASY-NEG-02** | 拿對稱金鑰（`AES_256_GCM`）呼叫 `/asymmetric/sign` 或 `/public-key` | `GET /api/v1/kms/asymmetric/public-key?keyRef=keys/orders-payment-kek` | `400 Bad Request` | `PURPOSE_MISMATCH`<br>`retryable: false` |
| **ASY-NEG-03** | 對 `ED25519` 傳入 `prehashed = true` | `POST /api/v1/kms/asymmetric/sign`<br>`{"keyRef":"keys/jwt-ed25519","dataBase64":"...","prehashed":true}` | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
| **ASY-NEG-04** | 傳入損毀或偽造的 RSA-OAEP 密文給 `/asymmetric/decrypt` | `POST /api/v1/kms/asymmetric/decrypt`<br>`{"keyRef":"keys/partner-rsa-oaep","ciphertextBase64":"AAAA"}` | `400 Bad Request` | `INTEGRITY_CHECK_FAILED`<br>`retryable: false` |
| **ASY-NEG-05** | 保險箱封存鎖定中（`SEALED`）執行簽章或解密 | 先呼叫模組 01 `/seal`，再呼叫 `/asymmetric/sign` | `423 Locked` | `BARRIER_SEALED`<br>`retryable: false` |
