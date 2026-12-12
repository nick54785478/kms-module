# 02. 業務金鑰生命週期與 BYOK — OpenAPI（Swagger UI）測試情境手冊

> **測試入口**：`http://localhost:8080/swagger-ui.html` → 展開 **`02. Key Lifecycle & BYOK`**  
> **對應控制器**：[KeyLifecycleController.java](../../src/main/java/com/kms/module/presentation/controller/KeyLifecycleController.java)  
> **測試目標**：直接透過 OpenAPI / Swagger UI 依序執行完整業務金鑰生命週期與 BYOK 匯入情境、異常邊界情境，核對回傳之 HTTP 狀態碼與 JSON 結果。

---

## 0. 白話說明：這組 API 到底是在幹嘛的？

延續模組 01 的「銀行大金庫」比喻：模組 01 管的是**金庫大門的開關**；而這組 02 API 管理的，是**大金庫裡面那一排排專屬各業務系統的「業務鑰匙（金鑰）」**（例如訂單加密鑰匙、帳單簽章鑰匙、Webhook 驗證鑰匙）。

每把業務鑰匙都**永遠鎖在金庫內、不可匯出明文**，而且支援**多版本管理（v1 → v2 → v3）**，方便定期換鑰匙卻不用一口氣停機重加密全部歷史資料：

| API 動作 | 銀行金庫比喻 | 真實世界什麼時候會用到？ |
| :--- | :--- | :--- |
| **`POST /keys`** | 在金庫裡鑄造一把新鑰匙 | 新上線一個業務模組（例如「付款服務」或「電子發票簽章」），向 KMS 申請一把專屬用途的對稱、非對稱或 HMAC 金鑰。 |
| **`GET /keys/detail`** | 查某把鑰匙的規格與版本紀錄 | 查這把鑰匙現在最新是第幾版、最低允許解密到第幾版、是否允許刪除；若是非對稱金鑰，還能拿到可公開發給外部驗章的 **PEM 公鑰**（**私鑰永遠不會出現**）。 |
| **`GET /keys`** | 列出金庫內所有鑰匙目錄 | 維運盤點目前系統建了哪些鑰匙，或用 `prefix` 前綴（如 `keys/orders-`）只列出特定部門／業務的鑰匙。 |
| **`POST /keys/rotate`** | 幫鑰匙換新版本（v1 → v2） | 依據資安合規要求（例如每 90 天輪換一次）升級出新版鑰匙：未來新資料用 v2 加密，舊資料依然可以用 v1 解密，**服務完全零中斷**。 |
| **`PUT /keys/version-policy`** | 調整鑰匙的最低使用版本門檻 | 例如所有歷史資料都已重加密成 v2 後，調高 `minDecryptionVersion = 2` 正式軟停用 v1（若發現漏網舊資料仍可隨時調回 1 回滾）。 |
| **`PUT /keys/deletion-protection`** | 開啟或關閉鑰匙刪除保護鎖 | 高風險報廢前置操作：與日常版本門檻分離便於權限隔離；報廢金鑰前必須先明確把安全鎖 `deletionAllowed` 打開（防手滑誤刪）。 |
| **`POST /keys/trim`** | 徹底銷毀過期舊版本（v1 永久抹除） | 懷疑某個舊版本外洩，或舊版本已確認不再需要，將低於 `minAvailableVersion` 的舊版本材料**不可逆永久清零**。 |
| **`POST /keys/purge`** | 徹底銷毀整把業務鑰匙 | 整個業務下線且符合法規銷毀條件時，永久刪除整把金鑰與全部歷史版本（採**雙重保險**：必須先 `PUT /deletion-protection` 開啟 `deletionAllowed=true`，且請求內帶 `confirmPurge=true`）。 |
| **`POST /keys/import`** | 客戶自帶鑰匙入庫（BYOK） | 金融／大型企業客戶要求用「自己離線 HSM 產生的鑰匙」來加密資料，不願用 KMS 隨機產生的鑰匙；透過此端點把外部金鑰安全包裹送進金庫托管（送入後立即清零記憶體）。 |

---

## 1. 測試前準備與端點總覽

### 1.1 必要前置條件（未完成將回傳 `423 BARRIER_SEALED`）
1. **確認金庫大門已打開（`UNSEALED`）**：
   * 開始任何模組 02 測試前，請先到 **`01. Vault & Seal (Barrier)`** 呼叫 `GET /api/v1/kms/barrier/status`，確認回傳 `"status": "UNSEALED"`。
   * **為什麼會遇到 `BARRIER_SEALED`？**
     * 在 `openbao` 模式（預設）下，每當 **OpenBao Docker 容器重啟**，或是剛在模組 01 測過 **`POST /api/v1/kms/barrier/seal`**，整座 OpenBao 金庫就會自動上鎖。
     * **解決方式**：呼叫模組 01 的 `POST /api/v1/kms/barrier/unseal`，依序送出本機初始化時留存的 `unseal_keys_b64` 分片（例如 `vault-cluster-*.json` 內的分片，通常需湊齊 3 份），直到 `status` 變回 `"UNSEALED"`。
   * 若使用 `in-memory` 模式，每次重啟應用程式皆需先執行模組 01 的 `initialize` → `unseal`。
2. **確認 OpenBao Token 已設定（僅 `openbao` 模式需要）**：
   * 透過環境變數 `KMS_OPENBAO_TOKEN=<您的 Token>`，或於 `src/main/resources/application-local.yml`（已列入 `.gitignore`）設定 `kms.openbao.token`。
   * `kms.openbao.auto-enable-transit` 預設為 `true`，首次建鑰時若 OpenBao 尚未掛載 `transit/` 引擎會自動啟用。

### 1.2 啟動模式與 `providerId` 對照
* **OpenBao 實機模式（預設）**：直接執行 [Application.java](../../src/main/java/com/kms/module/Application.java)（`kms.provider=openbao`、`kms.openbao.uri=http://localhost:8200`）→ 所有回應的 `"providerId"` 為 **`"openbao"`**。
* **零依賴記憶體模式**：啟動參數加上 `--kms.provider=in-memory` → 所有回應的 `"providerId"` 為 **`"in-memory"`**。
* **選配資料庫目錄同步（可選）**：額外開啟 `kms.persistence.jpa.enabled=true` 並配置 `spring.datasource.*` 即會將非敏感中繼資料即時寫入 `kms_key_catalog` 表。

### 1.3 合法 `keyRef` 路徑格式與 Swagger UI 端點清單
* **支援兩種 `keyRef` 格式**：
  1. 輕量簡化格式：`keys/{名稱}`（例如 `keys/orders-payment-kek`）
  2. Google KMS 相容階層格式：`projects/{p}/locations/{l}/keyRings/{kr}/cryptoKeys/{k}`
* **Swagger UI 端點清單**：
  1. `POST /api/v1/kms/keys` — 建立業務金鑰
  2. `GET /api/v1/kms/keys/detail?keyRef=...` — 查詢單一金鑰詳細資訊
  3. `GET /api/v1/kms/keys?prefix=...` — 列出金鑰清單
  4. `POST /api/v1/kms/keys/rotate` — 輪換金鑰版本
  5. `PUT /api/v1/kms/keys/version-policy` — 更新金鑰最低解密／加密版本門檻策略
  6. `PUT /api/v1/kms/keys/deletion-protection` — 更新金鑰刪除保護開關（高風險前置）
  7. `POST /api/v1/kms/keys/trim` — 裁剪並抹除舊版金鑰
  8. `POST /api/v1/kms/keys/purge` — 不可逆清除整把金鑰
  9. `POST /api/v1/kms/keys/import` — 匯入自有金鑰（BYOK）

---

## 情境一：新業務上線 — 建立三種用途金鑰並盤點查詢（主流程）

> **實際應用情境**：電商平台的「訂單模組」與「稽核模組」準備上線，分別需要：(1) 一把 AES-256-GCM 對稱鑰匙加密付款資訊；(2) 一把 Ed25519 非對稱鑰匙做數位簽章（並取出公鑰給合作夥伴驗章）；(3) 一把 HMAC-SHA256 鑰匙做 Webhook 驗證。建立完成後透過查詢與前綴清單確認三把金鑰都已就定位。  
> **前置條件**：保險箱已解封（`UNSEALED`）。

### Step 1：建立對稱加解密金鑰（AES-256-GCM）
* **API**：`POST /api/v1/kms/keys`
* **Request Body**：
```json
{
  "keyRef": "keys/orders-payment-kek",
  "purpose": "ENCRYPT_DECRYPT",
  "algorithm": "AES_256_GCM",
  "protectionLevel": "SOFTWARE",
  "deletionAllowed": false
}
```
* **預期 HTTP 狀態碼**：`201 Created`
* **預期 Response JSON**：
```json
{
  "keyRef": "keys/orders-payment-kek",
  "purpose": "ENCRYPT_DECRYPT",
  "algorithm": "AES_256_GCM",
  "protectionLevel": "SOFTWARE",
  "providerId": "openbao",
  "latestVersion": 1,
  "deletionAllowed": false
}
```
* **驗證與排錯重點**：
  * `providerId` 依啟動模式回傳 `"openbao"`（預設實機）或 `"in-memory"`（記憶體模式）。
  * **若收到 `423 Locked`（`errorCode = "BARRIER_SEALED"`, `"OpenBao barrier is sealed"`）**：代表金庫大門目前為上鎖狀態（例如容器重啟或剛測過模組 01 的 `seal`），請先回到 **`01. Vault & Seal (Barrier)`** 執行 `unseal` 解封至 `UNSEALED` 後重試。
  * **若收到 `409 Conflict`（`errorCode = "KEY_ALREADY_EXISTS"`）**：代表之前已在 OpenBao 建過同名金鑰，可改換 `keyRef` 名稱或先依「情境三」清除舊金鑰後重測。
  * **若收到 `503 Service Unavailable`（`errorCode = "ENGINE_UNAVAILABLE"`）**：請檢查 OpenBao 容器是否已啟動（`http://localhost:8200`）以及 `KMS_OPENBAO_TOKEN`（或 `application-local.yml`）是否已正確設定。

### Step 2：建立非對稱簽章金鑰（Ed25519）
* **API**：`POST /api/v1/kms/keys`
* **Request Body**：
```json
{
  "keyRef": "keys/orders-invoice-sign",
  "purpose": "ASYMMETRIC_SIGN",
  "algorithm": "ED25519",
  "protectionLevel": "SOFTWARE",
  "deletionAllowed": false
}
```
* **預期 HTTP 狀態碼**：`201 Created`（`latestVersion = 1`、`algorithm = "ED25519"`）。

### Step 3：建立訊息驗證碼金鑰（HMAC-SHA256）
* **API**：`POST /api/v1/kms/keys`
* **Request Body**：
```json
{
  "keyRef": "keys/billing-webhook-hmac",
  "purpose": "MAC",
  "algorithm": "HMAC_SHA256"
}
```
* **預期 HTTP 狀態碼**：`201 Created`（省略 `protectionLevel` 與 `deletionAllowed` 時預設為 `SOFTWARE` 與 `false`）。

### Step 4：查詢非對稱簽章金鑰詳細資訊（確認可拿公鑰、絕不外洩私鑰）
* **API**：`GET /api/v1/kms/keys/detail?keyRef=keys/orders-invoice-sign`
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "keyRef": "keys/orders-invoice-sign",
  "purpose": "ASYMMETRIC_SIGN",
  "algorithm": "ED25519",
  "protectionLevel": "SOFTWARE",
  "providerId": "openbao",
  "latestVersion": 1,
  "minDecryptionVersion": 1,
  "minEncryptionVersion": 0,
  "minAvailableVersion": 1,
  "deletionAllowed": false,
  "exportable": false,
  "imported": false,
  "versions": [
    {
      "version": 1,
      "available": true,
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
      "createdAtMs": 1700000000000
    }
  ]
}
```
* **驗證重點**：`exportable` 必為 `false`、`versions[0].publicKeyPem` 包含標準 PEM 公鑰，且回應中絕不會出現私鑰欄位。

### Step 5：以前綴過濾盤點訂單業務所屬金鑰
* **API**：`GET /api/v1/kms/keys?prefix=keys/orders-`
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "keyRefs": [
    "keys/orders-invoice-sign",
    "keys/orders-payment-kek"
  ],
  "totalCount": 2,
  "providerId": "openbao"
}
```
* **驗證重點**：`keys/billing-webhook-hmac` 被自動過濾掉，只回傳前綴相符的 2 把金鑰（`providerId` 依模式為 `"openbao"` 或 `"in-memory"`）。

---

## 情境二：定期金鑰輪換、淘汰舊版與不可逆裁剪（v1 → v2 → v3）

> **實際應用情境**：合規稽核要求每季輪換一次 `keys/orders-payment-kek`。操作兩次輪換將版本推進到 v3 後，團隊已完成所有歷史密文的重加密升級，因此調高最低加減密版本門檻到 v2，並永久裁剪抹除已經退役的 v1 金鑰材料。  
> **前置條件**：已完成情境一，`keys/orders-payment-kek` 目前版本為 `1`。

### Step 1：第 1 次輪換（v1 → v2）
* **API**：`POST /api/v1/kms/keys/rotate`
* **Request Body**：
```json
{
  "keyRef": "keys/orders-payment-kek"
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "keyRef": "keys/orders-payment-kek",
  "latestVersion": 2,
  "minDecryptionVersion": 1,
  "cachesInvalidated": true
}
```
* **驗證重點**：`latestVersion` 升為 `2`、`minDecryptionVersion` 仍為 `1`（相容舊資料解密），且 `cachesInvalidated = true`。

### Step 2：第 2 次輪換（v2 → v3）
* **API**：`POST /api/v1/kms/keys/rotate`
* **Request Body**：`{ "keyRef": "keys/orders-payment-kek" }`
* **預期 HTTP 狀態碼**：`200 OK`，`latestVersion = 3`。

### Step 3：調高最低解密與加密版本門檻至 v2（禁止再使用 v1）
* **API**：`PUT /api/v1/kms/keys/version-policy`
* **Request Body**：
```json
{
  "keyRef": "keys/orders-payment-kek",
  "minDecryptionVersion": 2,
  "minEncryptionVersion": 2
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "keyRef": "keys/orders-payment-kek",
  "latestVersion": 3,
  "minDecryptionVersion": 2,
  "minEncryptionVersion": 2,
  "cachesInvalidated": true
}
```

### Step 4：永久裁剪抹除 v1 金鑰材料
* **API**：`POST /api/v1/kms/keys/trim`
* **Request Body**：
```json
{
  "keyRef": "keys/orders-payment-kek",
  "minAvailableVersion": 2
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "keyRef": "keys/orders-payment-kek",
  "minAvailableVersion": 2,
  "latestVersion": 3,
  "cachesInvalidated": true
}
```

### Step 5：查詢確認 v1 已標記為不可用
* **API**：`GET /api/v1/kms/keys/detail?keyRef=keys/orders-payment-kek`
* **預期 HTTP 狀態碼**：`200 OK`
* **驗證重點**：`minAvailableVersion = 2`，`versions` 清單中 `version = 1` 的 `available` 已變為 `false`，`version = 2` 與 `version = 3` 維持 `true`。

---

## 情境三：雙重防誤刪機制 — 安全報廢與不可逆清除（Purge）

> **實際應用情境**：假設測試用金鑰不再使用需要永久銷毀。為了防止維運人員手滑誤刪正在服役的生產金鑰，系統強制要求**兩道關卡**：(1) 先透過高風險獨立端點 `PUT /deletion-protection` 明確打開 `deletionAllowed = true`；(2) 再呼叫 `POST /purge` 並帶入 `confirmPurge = true`。  
> **前置條件**：`keys/orders-payment-kek` 目前 `deletionAllowed = false`。

### Step 1：未解鎖刪除保護直接嘗試清除（預期被擋下）
* **API**：`POST /api/v1/kms/keys/purge`
* **Request Body**：
```json
{
  "keyRef": "keys/orders-payment-kek",
  "confirmPurge": true
}
```
* **預期 HTTP 狀態碼**：`409 Conflict`
* **預期 Response JSON**：
```json
{
  "errorCode": "KEY_VERSION_UNUSABLE",
  "message": "Deletion is not allowed for key (enable deletionAllowed first): keys/orders-payment-kek",
  "retryable": false
}
```

### Step 2：明確開啟刪除保護開關
* **API**：`PUT /api/v1/kms/keys/deletion-protection`
* **Request Body**：
```json
{
  "keyRef": "keys/orders-payment-kek",
  "deletionAllowed": true
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "keyRef": "keys/orders-payment-kek",
  "latestVersion": 3,
  "deletionAllowed": true,
  "cachesInvalidated": true
}
```

### Step 3：帶 `confirmPurge = true` 正式不可逆清除
* **API**：`POST /api/v1/kms/keys/purge`
* **Request Body**：
```json
{
  "keyRef": "keys/orders-payment-kek",
  "confirmPurge": true
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "keyRef": "keys/orders-payment-kek",
  "purged": true,
  "cachesInvalidated": true
}
```

### Step 4：驗證該金鑰已永久消失
* **API**：`GET /api/v1/kms/keys/detail?keyRef=keys/orders-payment-kek`
* **預期 HTTP 狀態碼**：`404 Not Found`，`errorCode = "KEY_NOT_FOUND"`。

---

## 情境四：企業自有金鑰入庫（BYOK — Bring Your Own Key）

> **實際應用情境**：銀行合作夥伴要求所有交換資料必須使用他們自己產生的 256-bit（32 bytes）AES 鑰匙，且**禁止 KMS 擅自自動輪換**（日後要換版本必須由客戶再次提供新材料匯入）。  
> **前置條件**：保險箱已解封（`UNSEALED`）。下方範例使用 32 bytes 全 1 測試材料之 Base64：`AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=`。

### Step 1：匯入第 1 版自有金鑰（關閉自動輪換）
* **API**：`POST /api/v1/kms/keys/import`
* **Request Body**：
```json
{
  "keyRef": "keys/partner-bank-byok",
  "purpose": "ENCRYPT_DECRYPT",
  "algorithm": "AES_256_GCM",
  "protectionLevel": "SOFTWARE",
  "rawMaterialBase64": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
  "allowRotation": false
}
```
* **預期 HTTP 狀態碼**：`201 Created`
* **預期 Response JSON**：
```json
{
  "keyRef": "keys/partner-bank-byok",
  "purpose": "ENCRYPT_DECRYPT",
  "algorithm": "AES_256_GCM",
  "importedVersion": 1,
  "providerId": "openbao",
  "cachesInvalidated": true
}
```
* **驗證重點**：OpenBao 實機模式下會自動向 OpenBao 取得包裹公鑰並以 RFC 5649 AES-KWP + RSA-OAEP-SHA256 完成安全入庫，送入後立即清零記憶體中的 `rawMaterialBase64` 位元組（`providerId` 依模式為 `"openbao"` 或 `"in-memory"`）。

### Step 2：嘗試對禁止輪換的 BYOK 金鑰執行自動輪換（預期被擋下）
* **API**：`POST /api/v1/kms/keys/rotate`
* **Request Body**：`{ "keyRef": "keys/partner-bank-byok" }`
* **預期 HTTP 狀態碼**：`400 Bad Request`，`errorCode = "INVALID_ARGUMENT"`。

### Step 3：由客戶再次匯入第 2 版自有金鑰（版本號自動遞增為 2）
* **API**：`POST /api/v1/kms/keys/import`
* **Request Body**：
```json
{
  "keyRef": "keys/partner-bank-byok",
  "purpose": "ENCRYPT_DECRYPT",
  "algorithm": "AES_256_GCM",
  "rawMaterialBase64": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
  "allowRotation": false
}
```
* **預期 HTTP 狀態碼**：`201 Created`，`importedVersion = 2`。

### Step 4：查詢確認 `imported = true` 且已有 2 個版本
* **API**：`GET /api/v1/kms/keys/detail?keyRef=keys/partner-bank-byok`
* **預期 HTTP 狀態碼**：`200 OK`，`imported = true`、`latestVersion = 2`、`exportable = false`。

---

## 情境五：異常與邊界條件測試清單（Negative Scenarios）

> **實際應用情境**：驗證「金庫上鎖時偷建金鑰」、「路徑穿越攻擊」、「把簽章演算法亂配給對稱加密」、「金鑰名稱重複」、「BYOK 長度錯誤或偽造 Base64」等防呆與資安護欄，確認所有異常皆回傳標準 HTTP 狀態碼與脫敏錯誤碼。

| 編號 | 測試情境 | 前置狀態 | 呼叫 API 與測試資料 | 預期 HTTP 狀態碼 | 預期 `errorCode` / `retryable` |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **KEY-NEG-01** | 保險箱尚未初始化就建鑰 | `UNINITIALIZED` | `POST /api/v1/kms/keys`<br>`{"keyRef":"keys/a","purpose":"ENCRYPT_DECRYPT","algorithm":"AES_256_GCM"}` | `409 Conflict` | `BARRIER_UNINITIALIZED`<br>`retryable: false` |
| **KEY-NEG-02** | 保險箱處於封存鎖定中建鑰或查鑰 | `SEALED` | `POST /api/v1/kms/keys`<br>`{"keyRef":"keys/a","purpose":"ENCRYPT_DECRYPT","algorithm":"AES_256_GCM"}` | `423 Locked` | `BARRIER_SEALED`<br>`retryable: false` |
| **KEY-NEG-03** | 用途與演算法不匹配（防誤用） | `UNSEALED` | `POST /api/v1/kms/keys`<br>`{"keyRef":"keys/bad-spec","purpose":"ENCRYPT_DECRYPT","algorithm":"ED25519"}` | `400 Bad Request` | `PURPOSE_MISMATCH`<br>`retryable: false` |
| **KEY-NEG-04** | 金鑰路徑含路徑穿越或非法格式 | `UNSEALED` | `POST /api/v1/kms/keys`<br>`{"keyRef":"keys/../etc/passwd","purpose":"ENCRYPT_DECRYPT","algorithm":"AES_256_GCM"}` | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
| **KEY-NEG-05** | 重複建立同名金鑰 | `UNSEALED` 且金鑰已存在 | `POST /api/v1/kms/keys`<br>`{"keyRef":"keys/orders-invoice-sign","purpose":"ASYMMETRIC_SIGN","algorithm":"ED25519"}` | `409 Conflict` | `KEY_ALREADY_EXISTS`<br>`retryable: false` |
| **KEY-NEG-06** | 查詢或輪換不存在的金鑰 | `UNSEALED` | `GET /api/v1/kms/keys/detail?keyRef=keys/not-exists` | `404 Not Found` | `KEY_NOT_FOUND`<br>`retryable: false` |
| **KEY-NEG-07** | `minDecryptionVersion` 大於 `latestVersion` | `UNSEALED`（`latestVersion=1`） | `PUT /api/v1/kms/keys/version-policy`<br>`{"keyRef":"keys/orders-invoice-sign","minDecryptionVersion":99}` | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
| **KEY-NEG-08** | 清除金鑰時未勾選二次確認 `confirmPurge=false` | `UNSEALED` | `POST /api/v1/kms/keys/purge`<br>`{"keyRef":"keys/orders-invoice-sign","confirmPurge":false}` | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
| **KEY-NEG-09** | BYOK 傳入不合法 Base64 或非 32-byte AES 材料 | `UNSEALED` | `POST /api/v1/kms/keys/import`<br>`{"keyRef":"keys/bad-byok","purpose":"ENCRYPT_DECRYPT","algorithm":"AES_256_GCM","rawMaterialBase64":"not-valid-base64!!!"}` | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
| **KEY-NEG-10** | 嘗試將 BYOK 版本匯入一般非 BYOK 金鑰 | `UNSEALED` | `POST /api/v1/kms/keys/import`<br>`{"keyRef":"keys/orders-invoice-sign","purpose":"ASYMMETRIC_SIGN","algorithm":"ED25519","rawMaterialBase64":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}` | `400 Bad Request` / `409 Conflict` | `INVALID_ARGUMENT` 或 `KEY_ALREADY_EXISTS`<br>`retryable: false` |

---

## 附錄：HTTP 狀態碼與 `errorCode` 速查表

| HTTP Status | 對應之 `errorCode` | 白話意義 |
| :---: | :--- | :--- |
| `201 Created` | — | 新金鑰建立或 BYOK 匯入成功 |
| `200 OK` | — | 查詢、列表、輪換、更新組態、裁剪、清除成功 |
| `400 Bad Request` | `INVALID_ARGUMENT`、`PURPOSE_MISMATCH` | 路徑格式不合法、用途與演算法錯配、門檻超界、未帶 `confirmPurge=true` 或 Base64/長度錯誤 |
| `404 Not Found` | `KEY_NOT_FOUND` | 查無指定路徑之業務金鑰 |
| `409 Conflict` | `BARRIER_UNINITIALIZED`、`KEY_ALREADY_EXISTS`、`KEY_VERSION_UNUSABLE` | 保險箱尚未初始化、金鑰重複建立、或未開啟 `deletionAllowed` 即嘗試清除 |
| `423 Locked` | `BARRIER_SEALED` | 金庫大門已上鎖，須先至模組 01 解封後才可操作任何業務金鑰 |
| `503 Service Unavailable` | `ENGINE_UNAVAILABLE` | 底層 OpenBao 服務暫時斷線或不可用（`retryable = true`） |
