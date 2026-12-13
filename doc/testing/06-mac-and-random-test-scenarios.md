# 06. 訊息驗證碼與安全隨機數 — OpenAPI（Swagger UI）測試情境手冊

> **測試入口**：`http://localhost:8080/swagger-ui.html` → 展開 **`06. MAC & Randomness`**  
> **對應控制器**：[MacAndRandomController.java](../../src/main/java/com/kms/module/presentation/controller/MacAndRandomController.java)  
> **測試目標**：透過 OpenAPI / Swagger UI 測試 HMAC-SHA256／512 簽發、常數時間驗簽、金鑰輪換後相容歷史驗證，以及密碼學安全隨機數產生與邊界長度防呆。

---

## 0. 白話說明：這組 API 到底是在幹嘛的？

這組 API 提供兩個日常開發最常被寫錯、但安全要求極高的工具：

| API 動作 | 白話比喻 | 真實世界什麼時候會用到？ |
| :--- | :--- | :--- |
| **`POST /mac/sign`** | 用金庫裡的防偽密碼章產生「指紋標籤」 | (1) **Webhook / 內部 API 防竄改簽章**（比非對稱簽章快好幾倍）；(2) **可搜尋加密盲索引（Blind Index）**：手機號碼或身分證字號加密後沒辦法做 SQL `WHERE phone = ?`，額外存一欄用 HMAC 算出的確定性指紋就能安全查詢又不怕彩虹表反查！ |
| **`POST /mac/verify`** | 常數時間核對指紋標籤 | 核對 Webhook 請求或 API 簽章是否沒被竄改；全程採常數時間比對（防計時側信道攻擊），且金鑰輪換後仍能憑版本號驗證歷史標籤。 |
| **`POST /random/bytes`** | 向金庫高熵亂數機領取真正的安全亂數 | 產生 Session ID、CSRF Token、一次性驗證碼、Salt 或臨時密鑰（當 OpenBao 接上 HSM 時可直接取用硬體真隨機源 TRNG）。 |

---

## 1. 測試前準備與端點總覽

* **必要前置條件**：
  1. 至 **`01. Vault & Seal (Barrier)`** 確認金庫狀態為 `UNSEALED`。
  2. 至 **`02. Key Lifecycle & BYOK`** 建立一把 HMAC 金鑰：
     ```json
     {
       "keyRef": "keys/blind-index-hmac",
       "purpose": "MAC",
       "algorithm": "HMAC_SHA256"
     }
     ```
* **常用測試 Base64 資料速查**：
  * `"0912345678"` → `"MDkxMjM0NTY3OA=="`
  * `"0912345679"` → `"MDkxMjM0NTY3OQ=="`
* **Swagger UI 端點清單**：
  1. `POST /api/v1/kms/mac/sign` — 計算 HMAC 驗證碼
  2. `POST /api/v1/kms/mac/verify` — 常數時間驗證 HMAC 驗證碼
  3. `POST /api/v1/kms/random/bytes` — 產生密碼學安全隨機數（8 ～ 1024 bytes）

---

## 情境一：HMAC-SHA256 盲索引計算、驗證與竄改攔截（主流程）

> **實際應用情境**：使用者輸入手機號碼 `"0912345678"`，系統計算 HMAC-SHA256 作為資料庫盲索引（相同輸入與金鑰版本必得相同 MAC），並驗證正確資料通過、改動 1 碼立即失敗。

### Step 1：計算 HMAC-SHA256
* **API**：`POST /api/v1/kms/mac/sign`
* **Request Body**：
```json
{
  "keyRef": "keys/blind-index-hmac",
  "dataBase64": "MDkxMjM0NTY3OA=="
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "macBase64": "<MAC_V1_B64>",
  "keyRef": "keys/blind-index-hmac",
  "keyVersion": 1,
  "algorithm": "HMAC_SHA256",
  "providerId": "openbao"
}
```
* **驗證重點**：記下 `<MAC_V1_B64>`（解碼長度固定為 32 bytes；若為 `HMAC_SHA512` 則為 64 bytes）。

### Step 2：驗證正確資料與 MAC
* **API**：`POST /api/v1/kms/mac/verify`
* **Request Body**：
```json
{
  "keyRef": "keys/blind-index-hmac/versions/1",
  "dataBase64": "MDkxMjM0NTY3OA==",
  "macBase64": "<MAC_V1_B64>"
}
```
* **預期 HTTP 狀態碼**：`200 OK`，**`valid = true`**。

### Step 3：竄改 1 碼資料後驗證（預期 `valid = false`）
* **API**：`POST /api/v1/kms/mac/verify`
* **Request Body**：將 `dataBase64` 改為 `"MDkxMjM0NTY3OQ=="`（`"0912345679"`）
* **預期 HTTP 狀態碼**：`200 OK`，**`valid = false`**。

---

## 情境二：HMAC 金鑰輪換後相容驗證歷史 MAC（v1 → v2）

> **實際應用情境**：輪換 `keys/blind-index-hmac` 升至 v2 後，驗證歷史系統帶 `versions/1` 依然能核對舊的 `<MAC_V1_B64>`，而新的 `/mac/sign` 自動改用 v2 簽發。

### Step 1：輪換 HMAC 金鑰至 v2
* **API**：`POST /api/v1/kms/keys/rotate`（模組 `02. Key Lifecycle & BYOK`）
* **Request Body**：
```json
{
  "keyRef": "keys/blind-index-hmac"
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "keyRef": "keys/blind-index-hmac",
  "latestVersion": 2,
  "minDecryptionVersion": 1,
  "cachesInvalidated": true
}
```
* **驗證重點**：`latestVersion = 2` 且 `minDecryptionVersion = 1`（保留 v1 供歷史驗證相容）。

### Step 2：以 `versions/1` 驗證輪換前產出的舊版 MAC
* **API**：`POST /api/v1/kms/mac/verify`
* **Request Body**：
```json
{
  "keyRef": "keys/blind-index-hmac/versions/1",
  "dataBase64": "MDkxMjM0NTY3OA==",
  "macBase64": "<MAC_V1_B64>"
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "valid": true,
  "keyRef": "keys/blind-index-hmac",
  "keyVersion": 1,
  "algorithm": "HMAC_SHA256",
  "providerId": "openbao"
}
```
* **驗證重點**：輪換後指定 `/versions/1` 驗證歷史 `<MAC_V1_B64>` 仍回傳 `valid = true` 且 `keyVersion = 1`。

### Step 3：不指定版本呼叫 `/mac/sign`，確認自動採用 v2 簽發
* **API**：`POST /api/v1/kms/mac/sign`
* **Request Body**：
```json
{
  "keyRef": "keys/blind-index-hmac",
  "dataBase64": "MDkxMjM0NTY3OA=="
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "macBase64": "<MAC_V2_B64>",
  "keyRef": "keys/blind-index-hmac",
  "keyVersion": 2,
  "algorithm": "HMAC_SHA256",
  "providerId": "openbao"
}
```
* **驗證重點**：`keyVersion = 2`，且產出的 `<MAC_V2_B64>` 必然不同於情境一的 `<MAC_V1_B64>`（若為 `in-memory` 模式，`providerId` 會顯示 `"in-memory"`）。

---

## 情境三：密碼學安全隨機數產生與邊界防呆

### Step 1：產生 32 bytes 安全隨機數
* **API**：`POST /api/v1/kms/random/bytes`
* **Request Body**：
```json
{
  "lengthBytes": 32,
  "entropySource": "platform"
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "randomBytesBase64": "<32_BYTE_RANDOM_B64>",
  "lengthBytes": 32,
  "entropySource": "platform",
  "providerId": "openbao"
}
```
* **驗證重點**：連續呼叫兩次結果完全不同，且後端稽核 Log 絕不會印出任何亂數內容。

### Step 2：測試長度超界防呆（`< 8` 或 `> 1024`）
* **API**：`POST /api/v1/kms/random/bytes`
* **Request Body**：`{ "lengthBytes": 4 }` 或 `{ "lengthBytes": 2048 }`
* **預期 HTTP 狀態碼**：`400 Bad Request`，`errorCode = "INVALID_ARGUMENT"`。

---

## 情境四：異常與邊界條件測試清單（Negative Scenarios）

| 編號 | 測試情境 | 呼叫 API 與測試資料 | 預期 HTTP 狀態碼 | 預期 `errorCode` / `retryable` |
| :--- | :--- | :--- | :---: | :--- |
| **MAC-NEG-01** | 拿對稱加密金鑰（`AES_256_GCM`）呼叫 `/mac/sign` | `POST /api/v1/kms/mac/sign`<br>`keyRef: "keys/orders-payment-kek"` | `400 Bad Request` | `PURPOSE_MISMATCH`<br>`retryable: false` |
| **MAC-NEG-02** | 請求小於 8 bytes 或大於 1024 bytes 隨機數 | `POST /api/v1/kms/random/bytes`<br>`{"lengthBytes":4}` / `{"lengthBytes":2048}` | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
| **MAC-NEG-03** | 查無指定 HMAC 金鑰 | `POST /api/v1/kms/mac/sign`<br>`keyRef: "keys/not-exists"` | `404 Not Found` | `KEY_NOT_FOUND`<br>`retryable: false` |
| **MAC-NEG-04** | 保險箱封存鎖定中（`SEALED`）呼叫 MAC 或亂數 API | 先呼叫模組 01 `/seal`，再呼叫 `/random/bytes` | `423 Locked` | `BARRIER_SEALED`<br>`retryable: false` |
