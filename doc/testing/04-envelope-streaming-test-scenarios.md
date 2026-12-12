# 04. 信封加密與大檔案串流加密 — OpenAPI（Swagger UI）測試情境手冊

> **測試入口**：`http://localhost:8080/swagger-ui.html` → 展開 **`04. Envelope & Stream Encryption`**  
> **對應控制器**：[EnvelopeCryptoController.java](../../src/main/java/com/kms/module/presentation/controller/EnvelopeCryptoController.java)  
> **測試目標**：直接透過 OpenAPI / Swagger UI 測試高併發信封加密（DEK 三維快取命中觀察、BoundAAD 隔離、跨模組快取清零），以及直接上傳／下載檔案實測 Google Tink 大檔案串流分塊加解密與截斷防呆。

---

## 0. 白話說明：模組 04 跟模組 03 差在哪？這組 API 在幹嘛的？

* **模組 03（直接對稱加密）**：每次加密都要把資料傳給遠端 OpenBao，由 OpenBao 幫你加密（適合 `<= 64 KiB` 的少量設定密碼／Token）。
* **模組 04（信封加密 & 大檔案串流）**：是 **80% 業務系統真正的主力高速加密通道**！原理就像「寄送機密包裹的**雙層信封**」：
  1. 先向 OpenBao 銀行金庫申請一把**本地專用小鑰匙（DEK）**，同時拿回這把小鑰匙被大鑰匙（KEK）鎖起來的「密文小鑰匙」。
  2. 把這把小鑰匙暫放在 Java 應用程式記憶體的**三維安全快取（Caffeine）**裡（最多用 **5 分鐘 / 1,000 筆 / 64 MiB**，任一達標立刻作廢並把記憶體歸零）。
  3. 業務系統接下來加密 1,000 筆訂單或用戶個資，通通在 **Java 本機靠 CPU 硬體加速（AES-NI）幾微秒搞定**，完全不用打 OpenBao 網路！最後把「密文小鑰匙＋加密後資料」一起打包成 **`kms:v1:...`**。
  4. 遇到**幾百 MB 的報表／PDF／影片大檔案**，改用 **`stream/seal`（Google Tink 分塊串流加密）**，每一份檔案申請專屬一次性小鑰匙（絕不進快取），邊讀邊切成 64 KiB 區塊加密，低記憶體不爆 OOM，而且偷刪尾端 1 個字節或調換區塊立刻驗章失敗！

| API 動作 | 白話比喻 | 真實世界什麼時候會用到？ |
| :--- | :--- | :--- |
| **`POST /envelope/seal`** | 高速本地信封上鎖（帶快取） | 每秒數千筆個資、地址、電話、大段 JSON 加密，把 OpenBao 網路流量降低 1,000 倍。 |
| **`POST /envelope/open`** | 拆開信封、驗明身分還原明文 | 從資料庫讀出 `kms:v1:...` 信封密文，請 OpenBao 解開小鑰匙後在本地核對 BoundAAD 與資料完整性還原明文（隨用隨清零）。 |
| **`POST /envelope/stream/seal`** | 大檔案專屬分塊裝箱上鎖 | 上傳 PDF、Excel 報表、備份壓縮檔或影像到 S3／物件儲存前進行串流加密。 |
| **`POST /envelope/stream/open`** | 大檔案邊下載邊驗章開箱 | 下載加密檔案還原，同時防範傳輸截斷、惡意竄改或分塊調包。 |

---

## 1. 測試前準備與端點總覽

* **必要前置條件**：
  1. 至 **`01. Vault & Seal (Barrier)`** 確認金庫狀態為 `UNSEALED`。
  2. 至 **`02. Key Lifecycle & BYOK`** 建立一把對稱 KEK（例如 `keys/orders-payment-kek`，`purpose = ENCRYPT_DECRYPT`，`algorithm = AES_256_GCM`）。
* **測試用 Base64 明文速查**：
  * `""`（空字串）→ 0-byte 空明文測試
  * `"Envelope PII Secret"` → `"RW52ZWxvcGUgUElJIFNlY3JldA=="`
* **Swagger UI 端點清單**：
  1. `POST /api/v1/kms/envelope/seal` — 單筆高速信封加密
  2. `POST /api/v1/kms/envelope/open` — 單筆信封解密
  3. `POST /api/v1/kms/envelope/stream/seal` — 檔案上傳串流分塊加密下載（`multipart/form-data`）
  4. `POST /api/v1/kms/envelope/stream/open` — 加密檔案上傳驗章解密下載（`multipart/form-data`）

---

## 情境一：信封加密與 DEK 三維快取命中觀察（主流程）

> **實際應用情境**：連續加密兩位不同用戶（`u01` 與 `u02`）的個資。觀察第 1 次呼叫向底層申請新 DEK（`dekCacheHit = false`），第 2 次立刻命中 Caffeine 本地快取（`dekCacheHit = true`），接著驗證兩人即使共用同一把快取 DEK，資料也完全隔離無法互解！

### Step 1：加密用戶 `u01` 的個資（首次未命中快取）
* **API**：`POST /api/v1/kms/envelope/seal`
* **Request Body**：
```json
{
  "keyRef": "keys/orders-payment-kek",
  "plaintextBase64": "RW52ZWxvcGUgUElJIFNlY3JldA==",
  "aad": {
    "tenant": "t01",
    "userId": "u01"
  }
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "encodedCiphertext": "kms:v1:<ENVELOPE_CIPHER_U01>",
  "keyRef": "keys/orders-payment-kek",
  "keyVersion": 1,
  "providerId": "openbao",
  "dekCacheHit": false
}
```
* **驗證重點**：`encodedCiphertext` 以 `kms:v1:` 開頭，首次呼叫 `dekCacheHit = false`；請保存為 `<ENV_U01>`。

### Step 2：立刻加密用戶 `u02` 的個資（驗證快取命中）
* **API**：`POST /api/v1/kms/envelope/seal`
* **Request Body**：
```json
{
  "keyRef": "keys/orders-payment-kek",
  "plaintextBase64": "RW52ZWxvcGUgUElJIFNlY3JldA==",
  "aad": {
    "tenant": "t01",
    "userId": "u02"
  }
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **驗證重點**：回傳 **`"dekCacheHit": true`**（免打 OpenBao，本地微秒完成），且新密文與 `<ENV_U01>` 完全不同。

### Step 3：以正確 AAD 解密 `<ENV_U01>`
* **API**：`POST /api/v1/kms/envelope/open`
* **Request Body**：
```json
{
  "encodedCiphertext": "<ENV_U01>",
  "aad": {
    "tenant": "t01",
    "userId": "u01"
  }
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "plaintextBase64": "RW52ZWxvcGUgUElJIFNlY3JldA==",
  "keyRef": "keys/orders-payment-kek",
  "keyVersion": 1,
  "providerId": "openbao"
}
```

### Step 4：測試 BoundAAD 紀錄隔離（拿 `u02` 的 AAD 嘗試解 `<ENV_U01>`）
* **API**：`POST /api/v1/kms/envelope/open`
* **Request Body**：
```json
{
  "encodedCiphertext": "<ENV_U01>",
  "aad": {
    "tenant": "t01",
    "userId": "u02"
  }
}
```
* **預期 HTTP 狀態碼**：`400 Bad Request`，`errorCode = "INTEGRITY_CHECK_FAILED"`。
* **驗證重點**：即便兩筆紀錄命中同一把快取 DEK，因為內層 AES-GCM 綁定了完整標頭與 `userAad`，絕無法交叉解密。

---

## 情境二：0-byte 空明文與跨模組快取清零聯動（Rotate / Barrier Seal）

> **實際應用情境**：驗證邊界空字串（0-byte）可正常信封加解密；並驗證當金鑰輪換（模組 02 `rotate`）後，本地 Caffeine DEK 快取會**立即被自動失效清零**，下一次 `seal` 自動換發新版 KEK 包裹的 DEK。

### Step 1：加密 0-byte 空明文
* **API**：`POST /api/v1/kms/envelope/seal`
* **Request Body**：`{ "keyRef": "keys/orders-payment-kek", "plaintextBase64": "" }`
* **預期**：`200 OK`，接著丟進 `/envelope/open` 精準還原 `plaintextBase64 = ""`。

### Step 2：至模組 02 執行金鑰輪換
* **API**：`POST /api/v1/kms/keys/rotate`
* **Request Body**：`{ "keyRef": "keys/orders-payment-kek" }`
* **預期**：`200 OK`，`latestVersion = 2`、`cachesInvalidated = true`。

### Step 3：再次呼叫 `/envelope/seal` 觀察快取已自動清零重建
* **API**：`POST /api/v1/kms/envelope/seal`
* **Request Body**：同情境一 Step 1
* **預期**：`200 OK`，**`dekCacheHit = false`** 且 **`keyVersion = 2`**（舊版 v1 DEK 已被自動清零驅逐）。

---

## 情境三：大檔案串流分塊加密與下載還原（Google Tink `StreamingAead`）

> **實際應用情境**：直接在 Swagger UI 上傳任意本機檔案（例如 `.txt`、`.pdf`、`.png`），實測以 Google Tink 分塊加密後下載 `.kms` 加密檔，再把 `.kms` 檔上傳解密還原出完全一致的原始檔案。

### Step 1：上傳任意測試檔案進行串流加密
* **API**：`POST /api/v1/kms/envelope/stream/seal`（`multipart/form-data`）
* **Form 參數**：
  * `file`：點選 Swagger UI 檔案選擇器上傳測試範本檔 [report.txt](./templates/report.txt)（共 `60,921 bytes`，搭配 `chunkSizeBytes = 16384` 可實際驗證跨 4 個分塊串流加密）
  * `keyRef`：`keys/orders-payment-kek`
  * `chunkSizeBytes`：`16384`（可留空預設 `65536`）
  * `aadKey`：`bucket`
  * `aadValue`：`finance-2026`
* **預期 HTTP 狀態碼**：`200 OK`（`Content-Type: application/octet-stream`），在 Swagger UI 點擊 **Download file** 儲存為 `report.txt.kms`。

### Step 2：上傳 `report.txt.kms` 進行驗章串流解密
* **API**：`POST /api/v1/kms/envelope/stream/open`（`multipart/form-data`）
* **Form 參數**：
  * `file`：上傳剛下載的 `report.txt.kms`
  * `aadKey`：`bucket`
  * `aadValue`：`finance-2026`
* **預期 HTTP 狀態碼**：`200 OK`，自動去除 `.kms` 副檔名並下載還原為 **`report.txt`**，內容與原始 [report.txt](./templates/report.txt) 100% 一致（SHA-256 應完全相同）。
  > **檔名設計說明**：為避免密文標頭外洩敏感檔名，`KMSS` 加密檔格式本身刻意不儲存原始檔名；本測試端點會在安全清洗檔名後自動去除結尾 `.kms` 還原檔名（若上傳檔案非 `.kms` 結尾，則預設下載為中性二進位檔名 `decrypted.bin`）。正式業務系統建議將原始檔名與 MIME Type 另存於業務資料庫。

### Step 3：測試串流防竄改／錯誤 AAD 防護
* **操作**：重複 Step 2，但把 `aadValue` 改為 `wrong-bucket`（或用文字編輯器刪掉 `report.txt.kms` 最後幾個字元後上傳）。
* **預期 HTTP 狀態碼**：`400 Bad Request`，`errorCode = "INTEGRITY_CHECK_FAILED"`（不釋出任何未驗章明文）。

---

## 情境四：異常與邊界條件測試清單（Negative Scenarios）

| 編號 | 測試情境 | 呼叫 API 與測試資料 | 預期 HTTP 狀態碼 | 預期 `errorCode` / `retryable` |
| :--- | :--- | :--- | :---: | :--- |
| **ENV-NEG-01** | 把模組 03 直接對稱密文誤傳給模組 04 `/envelope/open` | `POST /api/v1/kms/envelope/open` 帶入模組 03 密文 | `400 Bad Request` | `INTEGRITY_CHECK_FAILED`<br>`retryable: false` |
| **ENV-NEG-02** | 把非 `KMSS` 檔案（例如一般 `.txt`）丟給 `/stream/open` | `POST /api/v1/kms/envelope/stream/open` | `400 Bad Request` | `INTEGRITY_CHECK_FAILED`<br>`retryable: false` |
| **ENV-NEG-03** | 串流加密分塊大小低於 4096 或超過 4 MiB | `POST /api/v1/kms/envelope/stream/seal`<br>`chunkSizeBytes=1024` | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
| **ENV-NEG-04** | 使用非對稱簽章金鑰（如 Ed25519）做信封加密 | `POST /api/v1/kms/envelope/seal` | `400 Bad Request` | `PURPOSE_MISMATCH`<br>`retryable: false` |
| **ENV-NEG-05** | 保險箱封存中執行 `/seal` 或 `/open` | 先呼叫模組 01 `/seal`，再呼叫 `/envelope/seal` | `423 Locked` | `BARRIER_SEALED`<br>`retryable: false` |
