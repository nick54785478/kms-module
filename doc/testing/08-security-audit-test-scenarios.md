# 08. 操作稽核與防竄改追蹤 — OpenAPI（Swagger UI）測試情境手冊

> **測試入口**：`http://localhost:8080/swagger-ui.html` → 展開 **`08. Security Audit & Hash Chain`**  
> **對應控制器**：[AuditController.java](../../src/main/java/com/kms/module/presentation/controller/AuditController.java)  
> **測試目標**：驗證模組 01～07 的每一次操作（包含未打到 OpenBao 的本地 DEK／公鑰快取命中 `cacheHit = true`）皆完整寫入 SHA-256 防竄改雜湊鏈，並透過 Swagger UI 實測稽核查詢、防竄改完整性驗證與快取命中率觀測指標。

---

## 0. 白話說明：這組 API 到底是在幹嘛的？

銀行大金庫除了門鎖跟鑰匙外，還必須有一本 **「防撕頁、防塗改的進出登記簿」**。  
特別是模組 04（信封加密 DEK 快取）和模組 05（本地公鑰快取）命中快取時，請求**根本沒有送到 OpenBao**，所以 OpenBao 自己的審計日誌完全看不到！這組 08 API 就是在 Java 應用層把每一筆進出都串成 **區塊鏈式的 SHA-256 雜湊鏈（Hash Chain）**：

| API 動作 | 銀行登記簿比喻 | 真實世界什麼時候會用到？ |
| :--- | :--- | :--- |
| **`GET /audit/events`** | 查金庫進出登記簿（可依類型／操作／是否走快取篩選） | 資安人員追查某把金鑰什麼時候被誰輪換、哪次解密驗章失敗、以及有多少次是在本地快取完成（`cacheHit = true`）；且**絕對不含明文或密文**。 |
| **`POST /audit/verify`** | 驗算整本登記簿有沒有被偷改或撕頁 | 稽核查核（ISO 27001 / PCI-DSS / SOC2）一鍵從第 1 筆創世紀錄開始逐筆重算 SHA-256；只要有人偷改 1 個字元或刪掉 1 行，立刻報出第一筆異常序號。 |
| **`GET /audit/metrics`** | 看金庫營運儀表板 | 維運查看總操作次數、成功／失敗筆數、本地 DEK／公鑰快取命中率（`cacheHitRatio`）以及各錯誤碼統計分佈。 |

---

## 1. 測試前準備（選配 JSONL 防竄改落盤）

* **預設模式**：免任何額外設定，直接執行 [Application.java](../../src/main/java/com/kms/module/Application.java) 即自動啟用記憶體 SHA-256 雜湊鏈＋`KMS_AUDIT` 結構化日誌。
* **進階 JSONL 檔案落盤驗證（推薦體驗防竄改！）**：
  啟動參數加上 `--kms.audit.jsonl-path=./logs/kms-audit.jsonl`（或於 `application.yml` 設定 `kms.audit.jsonl-path`），每筆稽核事件都會即時寫入單行 JSONL；你可以手動打開該檔偷改 1 個字元，再呼叫 `POST /api/v1/kms/audit/verify` 親眼看系統當場抓包！

---

## 情境一：跨模組稽核捕捉（驗證本地快取命中 `cacheHit = true` 零盲區）

> **前置條件**：已完成模組 01 解封並於模組 02 建立 `keys/orders-payment-kek`（若尚未建立，請先呼叫 `POST /api/v1/kms/keys`）：
> ```json
> {
>   "keyRef": "keys/orders-payment-kek",
>   "purpose": "ENCRYPT_DECRYPT",
>   "algorithm": "AES_256_GCM",
>   "protectionLevel": "SOFTWARE",
>   "deletionAllowed": false
> }
> ```

### Step 1：先執行 2 次模組 04 信封加密製造一筆快取未命中＋一筆快取命中
1. **第 1 次呼叫**：`POST /api/v1/kms/envelope/seal`（預期回應 `dekCacheHit = false`）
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
2. **立即第 2 次呼叫**：`POST /api/v1/kms/envelope/seal`（預期回應 `dekCacheHit = true`，完全沒打到 OpenBao）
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

### Step 2：查詢近期全部稽核雜湊鏈紀錄
* **API**：`GET /api/v1/kms/audit/events?limit=10`
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON（節錄）**：
```json
{
  "entries": [
    {
      "sequenceNumber": 3,
      "eventId": "f2c9...",
      "category": "DATA_ACCESS",
      "operation": "envelope.seal",
      "keyRef": "keys/orders-payment-kek",
      "keyVersion": 1,
      "providerId": "openbao",
      "cacheHit": true,
      "outcome": "SUCCESS",
      "errorCode": null,
      "durationMs": 1,
      "timestampMs": 1797070000000,
      "prevHash": "<第 2 筆的 entryHash>",
      "entryHash": "<本筆 64 字元 SHA-256 雜湊>"
    }
  ],
  "totalReturned": 3,
  "latestSequence": 3,
  "latestEntryHash": "<第 3 筆的 entryHash>"
}
```
* **驗證重點**：
  * 核對第 3 筆的 `prevHash` **完全等於** 第 2 筆的 `entryHash`，第 1 筆的 `prevHash` 為 64 個 `0`（創世紀錄）。
  * 確認回應中完全沒有出現明文、密文或 DEK。

### Step 3：只篩選「本地快取命中」的稽核紀錄
* **API**：`GET /api/v1/kms/audit/events?operation=envelope.seal&cacheHit=true`
* **預期 HTTP 狀態碼**：`200 OK`，只回傳 `cacheHit = true` 的紀錄（補齊 OpenBao Server 端稽核盲區！）。

---

## 情境二：即時驗證 SHA-256 防竄改雜湊鏈與觀測指標

### Step 1：執行雜湊鏈完整性驗證
* **API**：`POST /api/v1/kms/audit/verify`
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "valid": true,
  "verifiedCount": 3,
  "firstBrokenSequence": null,
  "failureReason": null,
  "headHash": "<最新 64 字元 SHA-256 雜湊>"
}
```

### Step 2：（若啟用 `kms.audit.jsonl-path`）親手演練竄改抓包
1. 用記事本打開 `./logs/kms-audit.jsonl`，將第 2 行內的 `"openbao"` 改成 `"openba0"` 並儲存。
2. 再次呼叫 `POST /api/v1/kms/audit/verify`。
3. **預期 Response JSON**：
```json
{
  "valid": false,
  "verifiedCount": 1,
  "firstBrokenSequence": 2,
  "failureReason": "entryHash mismatch detected at sequence 2 (record content tampered)",
  "headHash": "<第 1 筆合法雜湊>"
}
```

### Step 3：查詢營運觀測指標與快取命中率
* **API**：`GET /api/v1/kms/audit/metrics`
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "totalOperations": 3,
  "successCount": 3,
  "failureCount": 0,
  "cacheHitCount": 1,
  "cacheMissCount": 2,
  "cacheHitRatio": 0.3333333333333333,
  "operationCounts": {
    "key.create": 1,
    "envelope.seal": 2
  },
  "errorCodeCounts": {}
}
```

---

## 情境三：異常與邊界條件測試清單（Negative Scenarios）

| 編號 | 測試情境 | 呼叫 API 與測試資料 | 預期 HTTP 狀態碼 | 預期 `errorCode` / `retryable` |
| :--- | :--- | :--- | :---: | :--- |
| **AUD-NEG-01** | 查詢時傳入不合法的 `category` | `GET /api/v1/kms/audit/events?category=INVALID` | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
| **AUD-NEG-02** | 查詢時傳入超出上限的 `limit`（超過 500 或小於 1） | `GET /api/v1/kms/audit/events?limit=999` | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
| **AUD-NEG-03** | 故意觸發一次錯誤 AAD 解密失敗後查指標 | 先讓 `/crypto/decrypt` 失敗一次，再查 `GET /api/v1/kms/audit/metrics` | `200 OK` | `failureCount >= 1` 且 `errorCodeCounts.INTEGRITY_CHECK_FAILED >= 1` |
