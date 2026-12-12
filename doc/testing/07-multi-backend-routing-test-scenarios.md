# 07. 多保護等級與跨後端遷移 — OpenAPI（Swagger UI）測試情境手冊

> **測試入口**：`http://localhost:8080/swagger-ui.html` → 展開 **`07. Multi-Backend Routing & Migration`**  
> **對應控制器**：[RoutingController.java](../../src/main/java/com/kms/module/presentation/controller/RoutingController.java)  
> **測試目標**：驗證多後端引擎盤點與保護等級查詢、執行期無鎖切換主力寫入引擎（雙讀單寫零停機），以及跨後端密文零停機遷移（支援對稱直接密文與信封密文）。

---

## 0. 白話說明：這組 API 到底是在幹嘛的？

把 KMS 想像成「多間不同安全等級的金庫分館」（例如：預設的 OpenBao 軟體金庫、未來的實體 HSM 金庫、雲端 GCP KMS、或測試用記憶體金庫）。這組 07 API 解決**「未來要搬家／換引擎，但不能停機」**的難題：

| API 動作 | 白話比喻 | 真實世界什麼時候會用到？ |
| :--- | :--- | :--- |
| **`GET /routing/backends`** | 盤點目前接了幾座金庫與健康狀態 | 維運查看目前系統掛載了哪些後端引擎（如 `openbao`、`in-memory`、未來 `pkcs11` / `gcp-kms`）、誰是目前主力寫入、哪幾座是健康 `UNSEALED` 狀態。 |
| **`PUT /routing/primary`** | 切換新資料要寫進哪一座金庫（雙讀單寫） | 準備把系統從舊引擎搬到新 HSM／雲端 KMS 時，一鍵把新寫入切到新引擎，同時舊密文依然能自動路由回舊引擎正常解密，**全程零停機**。 |
| **`POST /routing/migrate`** | 批次把舊金庫密文搬家到新金庫 | 掃描資料庫中由舊引擎產出的 `kms:v1:...`（不論是模組 03 直接密文或模組 04 信封密文），透過雙讀解密並以新引擎重新封裝，完成後就能安心退役舊引擎。 |

---

## 1. 測試前準備

* **單引擎模式（預設）**：直接執行 [Application.java](../../src/main/java/com/kms/module/Application.java)，`GET /api/v1/kms/routing/backends` 會顯示 1 座引擎（`openbao` 或 `--kms.provider=in-memory`）。
* **雙引擎演練模式（推薦測試切換與搬家！）**：
  在啟動參數加上 `--kms.routing.register-in-memory-secondary=true`（或於 `application.yml` / `application-local.yml` 將 `kms.routing.register-in-memory-secondary: true`），系統會同時註冊 **`openbao`** 與 **`in-memory`** 兩座引擎供你實測切換！
* **內建容錯重試保護（自動生效）**：
  所有 OpenBao 對稱加解密與 DataKey 呼叫皆自動受 `kms.resilience.*`（預設最多 3 次指數退避＋Jitter 重試、單次逾時 5 秒）保護；僅對暫時性 `503 ENGINE_UNAVAILABLE` 重試，對 `BARRIER_SEALED`、`INTEGRITY_CHECK_FAILED`、`KEY_NOT_FOUND` 等確定性錯誤 0 重試立即返回。

---

## 情境一：盤點已註冊後端引擎與保護等級過濾

### Step 1：查詢全部已註冊後端引擎
* **API**：`GET /api/v1/kms/routing/backends`
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON（雙引擎演練模式範例）**：
```json
{
  "primaryProviderId": "openbao",
  "backends": [
    {
      "providerId": "in-memory",
      "displayName": "In-Memory Secondary Software Engine (Migration/Drill)",
      "protectionLevel": "SOFTWARE",
      "primary": false,
      "supportsNativeAadRewrap": true,
      "supportedAlgorithms": ["AES_256_GCM", "CHACHA20_POLY1305", "ED25519", "EC_P256_SHA256", "RSA_PSS_2048_SHA256", "RSA_OAEP_2048_SHA256", "HMAC_SHA256", "HMAC_SHA512"],
      "healthy": true
    },
    {
      "providerId": "openbao",
      "displayName": "OpenBao Transit Secrets Engine",
      "protectionLevel": "SOFTWARE",
      "primary": true,
      "supportsNativeAadRewrap": false,
      "supportedAlgorithms": ["AES_256_GCM", "CHACHA20_POLY1305", "ED25519", "EC_P256_SHA256", "RSA_PSS_2048_SHA256", "RSA_OAEP_2048_SHA256", "HMAC_SHA256", "HMAC_SHA512"],
      "healthy": true
    }
  ],
  "totalCount": 2
}
```
* **驗證重點**：當 OpenBao 已解封（`UNSEALED`）時 `healthy = true`；若 OpenBao 被封存（`SEALED`）或離線時，`healthy` 會如實顯示 `false`。

### Step 2：依保護等級過濾（`SOFTWARE` / `HSM` / `EXTERNAL`）
* **API**：`GET /api/v1/kms/routing/backends?protectionLevel=SOFTWARE`
* **預期 HTTP 狀態碼**：`200 OK`，僅回傳 `protectionLevel == "SOFTWARE"` 的引擎。

---

## 情境二：雙讀單寫主力切換與跨後端密文遷移

> **前置條件**：OpenBao 已解封且已透過模組 02 建立 `keys/orders-payment-kek`（`AES_256_GCM`），並已透過模組 03 `/crypto/encrypt` 或模組 04 `/envelope/seal` 產出一筆 `kms:v1:...` 密文 `<CIPHER_OPENBAO>`。

### Step 1：執行同引擎或跨引擎密文遷移（`POST /routing/migrate`）
* **API**：`POST /api/v1/kms/routing/migrate`
* **Request Body（例如同為 `openbao` 跨金鑰遷移，或雙引擎環境指定 `targetProviderId`）**：
```json
{
  "encodedCiphertext": "<CIPHER_OPENBAO>",
  "targetProviderId": "openbao",
  "targetKeyRef": "keys/orders-payment-kek",
  "aad": {
    "tenantId": "t-001"
  }
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "encodedCiphertext": "kms:v1:<新封裝之密文>",
  "ciphertextMode": "SYMMETRIC",
  "sourceProviderId": "openbao",
  "targetProviderId": "openbao",
  "sourceKeyRef": "keys/orders-payment-kek",
  "targetKeyRef": "keys/orders-payment-kek",
  "previousKeyVersion": 1,
  "newKeyVersion": 1,
  "plaintextExposed": true
}
```
* **驗證重點**：
  * 若傳入模組 03 密文，`ciphertextMode` 自動辨識為 **`"SYMMETRIC"`**；
  * 若傳入模組 04 單筆信封密文，`ciphertextMode` 自動辨識為 **`"ENVELOPE"`**；
  * 遷移後的新密文可交由模組 03 `/crypto/decrypt` 或模組 04 `/envelope/open` 精準還原原始明文。

### Step 2：切換主力寫入後端（需先啟用雙引擎演練模式）
* **API**：`PUT /api/v1/kms/routing/primary`
* **Request Body**：
```json
{
  "targetProviderId": "in-memory"
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "previousProviderId": "openbao",
  "currentProviderId": "in-memory",
  "cachesCleared": true
}
```
* **驗證重點**：
  * 切換後再呼叫 `GET /api/v1/kms/routing/backends`，`primaryProviderId` 已變為 `"in-memory"`；
  * 拿原本 OpenBao 加密的 `<CIPHER_OPENBAO>` 去呼叫模組 03 `POST /api/v1/kms/crypto/decrypt`，**依然能成功還原明文**（雙讀路由驗證）！
  * 演練完可再呼叫一次 `PUT /api/v1/kms/routing/primary`（`{ "targetProviderId": "openbao" }`）切回 OpenBao 主力。

---

## 情境三：異常與邊界條件測試清單（Negative Scenarios）

| 編號 | 測試情境 | 呼叫 API 與測試資料 | 預期 HTTP 狀態碼 | 預期 `errorCode` / `retryable` |
| :--- | :--- | :--- | :---: | :--- |
| **RT-NEG-01** | 切換至尚未註冊的後端引擎 | `PUT /api/v1/kms/routing/primary`<br>`{"targetProviderId":"gcp-kms"}` | `404 Not Found` | `PROVIDER_NOT_FOUND`<br>`retryable: false` |
| **RT-NEG-02** | 遷移密文時指定未註冊的目標後端 | `POST /api/v1/kms/routing/migrate`<br>`targetProviderId: "pkcs11-hsm"` | `404 Not Found` | `PROVIDER_NOT_FOUND`<br>`retryable: false` |
| **RT-NEG-03** | 遷移密文時傳入錯誤 AAD 或損毀密文 | `POST /api/v1/kms/routing/migrate`<br>`aad: {"tenantId":"wrong"}` | `400 Bad Request` | `INTEGRITY_CHECK_FAILED`<br>`retryable: false` |
| **RT-NEG-04** | 傳入不合法的 `protectionLevel` 查詢參數 | `GET /api/v1/kms/routing/backends?protectionLevel=INVALID` | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
