# SaaS 多租戶隔離擴充 — 測試情境與 OpenAPI（Swagger UI）驗證手冊

> **對應設計規格**：[saas-multi-tenancy-design.md](../design/specs/saas-multi-tenancy-design.md)  
> **測試目標**：驗證在同一座 OpenBao 2.6.6 叢集（或 `in-memory` 引擎）啟用 `kms.tenancy.enabled=true` 後，多企業租戶開通、同名金鑰完全隔離、跨租戶密文防竊取、DEK／公鑰快取零汙染、單一租戶緊急停權，以及 VIP 客戶無停機遷移至獨立後端等完整情境。

---

## 0. 白話說明：這份測試要守住哪些底線？

把單座 OpenBao 想像成「一棟商辦金庫大樓」，裡面租給 **企業 A（`corp-a`）** 與 **企業 B（`corp-b`）** 兩間獨立金庫室。這份測試手冊的核心就是反覆攻擊並確認 **5 條紅線絕不被突破**：

1. **同名不打架**：`corp-a` 跟 `corp-b` 都能建一把叫 `keys/orders-payment-kek` 的金鑰，彼此完全獨立。
2. **密文偷不走**：就算 `corp-b` 偷拿到 `corp-a` 資料庫裡的密文，拿自己的租戶身分去解密也一定失敗。
3. **快取不串門**：`corp-a` 剛加密把 DEK 放進本地 Caffeine 快取，`corp-b` 接著加密絕對不會命中 `corp-a` 的 DEK。
4. **停權不波及**：把 `corp-b` 緊急停權並清零其快取時，`corp-a` 的線上加解密完全不受影響。
5. **注入擋得住**：任何偽造 Header（如 `X-Kms-Tenant: ../root`、`sys`、空字串）都在入口直接擋下。

---

## 1. 測試前準備

* **啟動設定**：
  * 啟用多租戶模式：`kms.tenancy.enabled=true`、`kms.tenancy.require-tenant-header=true`
  * OpenBao 實機模式：確認 OpenBao 2.6.6 容器處於 `UNSEALED` 狀態，且 Root / 管理 Token 具備 `sys/namespaces/*` 與 `+/sys/mounts/*` 權限。
  * 快速離線模式：啟動參數加 `--kms.provider=in-memory --kms.tenancy.enabled=true`。
* **通用 Header**：所有模組 02～07 的業務請求皆須帶入 HTTP Header：
  ```text
  X-Kms-Tenant: <tenantId>   （例如 corp-a 或 corp-b）
  ```

---

## 情境一：新企業租戶開通與清單盤點（Onboarding）

> **實際應用情境**：兩家新企業客戶 `corp-a` 與 `corp-b` 簽約上線，系統呼叫租戶管理 API 在同一座 OpenBao 內各自開通獨立 Namespace 與專屬 `transit/` 引擎。

### Step 1：開通企業租戶 `corp-a`
* **API**：`POST /api/v1/kms/tenants`
* **Request Body**：
```json
{
  "tenantId": "corp-a",
  "displayName": "Alpha Corp",
  "autoMountTransit": true
}
```
* **預期 HTTP 狀態碼**：`201 Created`
* **預期 Response JSON**：
```json
{
  "tenantId": "corp-a",
  "namespacePath": "corp-a/",
  "transitMounted": true,
  "status": "ACTIVE"
}
```

### Step 2：開通企業租戶 `corp-b`
* **API**：`POST /api/v1/kms/tenants`
* **Request Body**：`{ "tenantId": "corp-b", "displayName": "Beta Corp", "autoMountTransit": true }`
* **預期 HTTP 狀態碼**：`201 Created`，`status = "ACTIVE"`。

### Step 3：查詢已開通租戶清單
* **API**：`GET /api/v1/kms/tenants`
* **預期 HTTP 狀態碼**：`200 OK`，`tenants` 清單包含 `corp-a` 與 `corp-b`，`totalCount >= 2`。

---

## 情境二：雙租戶建立同名業務金鑰與獨立加解密（命名空間隔離）

> **實際應用情境**：`corp-a` 與 `corp-b` 都使用相同的微服務程式碼，因此建立完全同名的金鑰 `keys/orders-payment-kek`。驗證兩家企業各自獨立鑄鑰、輪換與加密，互不衝突。

### Step 1：以 `corp-a` 建立 `keys/orders-payment-kek`
* **API**：`POST /api/v1/kms/keys`
* **Header**：`X-Kms-Tenant: corp-a`
* **Request Body**：
```json
{
  "keyRef": "keys/orders-payment-kek",
  "purpose": "ENCRYPT_DECRYPT",
  "algorithm": "AES_256_GCM"
}
```
* **預期 HTTP 狀態碼**：`201 Created`，`latestVersion = 1`。

### Step 2：以 `corp-b` 建立「完全同名」的 `keys/orders-payment-kek`
* **API**：`POST /api/v1/kms/keys`
* **Header**：`X-Kms-Tenant: corp-b`
* **Request Body**：同 Step 1
* **預期 HTTP 狀態碼**：`201 Created`（**不可**回傳 `409 KEY_ALREADY_EXISTS`，證明底層 Namespace 完全隔離！）。

### Step 3：僅對 `corp-a` 執行輪換，驗證 `corp-b` 版本不受影響
1. `POST /api/v1/kms/keys/rotate`（Header `X-Kms-Tenant: corp-a`，Body `{"keyRef":"keys/orders-payment-kek"}`）→ `corp-a` 升至 `latestVersion = 2`。
2. `GET /api/v1/kms/keys/detail?keyRef=keys/orders-payment-kek`（Header `X-Kms-Tenant: corp-b`）→ 確認 `corp-b` 的 `latestVersion` **仍為 `1`**。

---

## 情境三：跨租戶越權解密與本地 DEK 快取汙染防禦（核心資安紅線）

> **實際應用情境**：模擬內部開發疏失或惡意租戶攻擊——拿 `corp-a` 加密出來的密文，改用 `corp-b` 的租戶身分嘗試解密，並驗證信封加密的本地 Caffeine DEK 快取不會發生跨租戶命中。

### Step 1：以 `corp-a` 執行對稱加密與信封加密
1. `POST /api/v1/kms/crypto/encrypt`（Header `X-Kms-Tenant: corp-a`）：
   * Body：`{ "keyRef": "keys/orders-payment-kek", "plaintextBase64": "Q29ycC1BIFNlY3JldA==", "aad": { "orderId": "ORD-1" } }`
   * 記下回傳之 `<SYM_CIPHER_A>`。
2. `POST /api/v1/kms/envelope/seal`（Header `X-Kms-Tenant: corp-a`）：
   * Body：`{ "keyRef": "keys/orders-payment-kek", "plaintextBase64": "Q29ycC1BIEVudmVsb3Bl", "aad": { "orderId": "ORD-1" } }`
   * 記下回傳之 `<ENV_CIPHER_A>`（`dekCacheHit = false`）。
3. 再次以 `corp-a` 呼叫同一支 `/envelope/seal` → 驗證回傳 **`dekCacheHit = true`**（`corp-a` 快取已預熱）。

### Step 2：驗證 `corp-b` 絕不命中 `corp-a` 的 DEK 快取
* **API**：`POST /api/v1/kms/envelope/seal`
* **Header**：`X-Kms-Tenant: corp-b`
* **Request Body**：`{ "keyRef": "keys/orders-payment-kek", "plaintextBase64": "Q29ycC1CIEVudmVsb3Bl", "aad": { "orderId": "ORD-1" } }`
* **預期 HTTP 狀態碼**：`200 OK`，且首次呼叫 **`dekCacheHit` 必為 `false`**（證明快取鍵已隔離為 `dek:v1:corp-b:...`，未命中 `corp-a` 快取！）。

### Step 3：拿 `corp-a` 的對稱與信封密文，冒用 `corp-b` 身分嘗試解密（預期全數攔截）
1. `POST /api/v1/kms/crypto/decrypt`（Header `X-Kms-Tenant: corp-b`，Body 帶入 `<SYM_CIPHER_A>` 與相同 `aad`）
   * **預期 HTTP 狀態碼**：`400 Bad Request`，`errorCode = "INTEGRITY_CHECK_FAILED"`（雙重防護：OpenBao `corp-b` 金鑰不符＋隱式 `__kms_tenant` AAD 驗證失敗）。
2. `POST /api/v1/kms/envelope/open`（Header `X-Kms-Tenant: corp-b`，Body 帶入 `<ENV_CIPHER_A>` 與相同 `aad`）
   * **預期 HTTP 狀態碼**：`400 Bad Request`，`errorCode = "INTEGRITY_CHECK_FAILED"`。

### Step 4：確認原租戶 `corp-a` 本身依然正常解密
* `POST /api/v1/kms/crypto/decrypt`（Header `X-Kms-Tenant: corp-a`，帶 `<SYM_CIPHER_A>`）→ **`200 OK`**，精準還原 `Q29ycC1BIFNlY3JldA==`。

---

## 情境四：單一租戶緊急停權與快取精準清零（故障隔離）

> **實際應用情境**：偵測到 `corp-b` 帳號異常或欠費下線，維運立即將 `corp-b` 停權，驗證 `corp-b` 所有操作立刻遭拒、快取清零，且 `corp-a` 線上服務 100% 不受影響。

### Step 1：緊急停用 `corp-b`
* **API**：`POST /api/v1/kms/tenants/corp-b/suspend`
* **Request Body**：`{ "reason": "security-anomaly-incident-42" }`
* **預期 HTTP 狀態碼**：`200 OK`，`status = "SUSPENDED"`、`cachesInvalidated = true`。

### Step 2：驗證 `corp-b` 被即刻阻斷
* 呼叫 `POST /api/v1/kms/crypto/encrypt`（Header `X-Kms-Tenant: corp-b`）
* **預期 HTTP 狀態碼**：`423 Locked`（或 `403 Forbidden`），`errorCode = "TENANT_SUSPENDED"`（`retryable = false`）。

### Step 3：驗證 `corp-a` 絲毫不受影響
* 呼叫 `POST /api/v1/kms/envelope/seal`（Header `X-Kms-Tenant: corp-a`）
* **預期 HTTP 狀態碼**：`200 OK`，且 **`dekCacheHit = true`**（證明僅清零 `corp-b` 快取，未誤傷 `corp-a` 熱快取！）。

---

## 情境五：VIP 租戶無停機遷移至獨立實體後端（整合模組 07）

> **實際應用情境**：`corp-a` 升級為金融級 VIP 方案，要求將密文從共用 OpenBao Namespace 無停機搬遷至專屬後端 `openbao-corp-a`（或 `pkcs11-hsm`）。

1. 於模組 07 確認 `GET /api/v1/kms/routing/backends` 已列出目標後端 `openbao-corp-a`（`healthy = true`）。
2. 帶 Header `X-Kms-Tenant: corp-a` 呼叫 `POST /api/v1/kms/routing/migrate`，指定 `encodedCiphertext = <SYM_CIPHER_A>`、`targetProviderId = "openbao-corp-a"`。
3. **預期結果**：`200 OK`，`sourceProviderId = "openbao"`、`targetProviderId = "openbao-corp-a"`，且遷移後的新密文可經由 `POST /api/v1/kms/crypto/decrypt` 正常還原明文。

---

## 情境六：異常與安全邊界測試清單（Negative & Penetration Scenarios）

| 編號 | 測試情境 | 呼叫方式與測試資料 | 預期 HTTP 狀態碼 | 預期 `errorCode` / `retryable` |
| :--- | :--- | :--- | :---: | :--- |
| **MT-NEG-01** | 啟用多租戶後漏傳 `X-Kms-Tenant` Header | 省略 Header 呼叫 `POST /api/v1/kms/keys` | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
| **MT-NEG-02** | 租戶 Header 路徑穿越或 Header 注入攻擊 | `X-Kms-Tenant: ../root` 或 `corp-a/sub` 或 `corp-a\r\nX-Vault-Token:x` | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
| **MT-NEG-03** | 嘗試開通系統保留字租戶 | `POST /api/v1/kms/tenants`<br>`{"tenantId":"sys"}` 或 `{"tenantId":"root"}` | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
| **MT-NEG-04** | 重複開通已存在之租戶 | 再次 `POST /api/v1/kms/tenants`（`tenantId = "corp-a"`） | `409 Conflict` | `TENANT_ALREADY_EXISTS`<br>`retryable: false` |
| **MT-NEG-05** | 使用尚未開通之租戶呼叫建鑰或加解密 | `X-Kms-Tenant: unknown-corp` 呼叫 `POST /api/v1/kms/keys` | `404 Not Found` | `TENANT_NOT_FOUND`<br>`retryable: false` |
| **MT-NEG-06** | 跨租戶查詢金鑰清單（驗證列表隔離） | `GET /api/v1/kms/keys`（`X-Kms-Tenant: corp-b`） | `200 OK` | 清單中**絕不可**出現僅存在於 `corp-a` 的金鑰 |
| **MT-NEG-07** | 併發壓力下的 `ThreadLocal` 上下文隔離 | 50 條執行緒同時交替帶 `corp-a` 與 `corp-b` 執行 1,000 次 `seal`＋`open` | 全部 `200 OK` | 0 筆跨租戶解密失敗、0 筆快取誤命中、請求結束後 ThreadLocal 必清空 |

---

## 附錄：自動化單元與整合測試驗收門檻（實作時必備）

依據 [.agents/AGENTS.md](../../.agents/AGENTS.md) 測試規範，實作 SaaS 多租戶擴充時須補齊以下測試並全數加上 Gherkin BDD 註解：
1. `TenantIdTest`：驗證字元白名單、長度邊界（2～63）、保留字（`root`/`sys`/`cubbyhole`）與路徑穿越拒絕。
2. `TenantVaultUseCaseTest`：驗證開通、重複開通、列表、停權與精準清零單一租戶快取。
3. `MultiTenantIsolationUseCaseTest`：驗證同名金鑰隔離、DEK／公鑰快取隔離、隱式 `__kms_tenant` AAD 防跨租戶密文複製、以及 50 執行緒併發零串擾。
4. `TenantVaultControllerTest`：驗證 `KmsTenantContextFilter` Header 萃取、缺漏與注入攔截、以及 REST 錯誤狀態碼映射。
5. `OpenBaoMultiTenantLiveIntegrationTest`：對真實 OpenBao 2.6.6 驗證 `POST /v1/sys/namespaces/{tenant}`、`X-Vault-Namespace` 掛載 `transit/` 與雙租戶端對端隔離（`finally` 自動清除測試 Namespace）。
