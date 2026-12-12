# 03. 對稱加解密與無明文重加密 — OpenAPI（Swagger UI）測試情境手冊

> **測試入口**：`http://localhost:8080/swagger-ui.html` → 展開 **`03. Symmetric Encryption & Rewrap`**  
> **對應控制器**：[SymmetricCryptoController.java](../../src/main/java/com/kms/module/presentation/controller/SymmetricCryptoController.java)  
> **測試目標**：直接透過 OpenAPI / Swagger UI 測試小型敏感資料的直接對稱 AEAD 加密、AAD 防密文替換驗證、金鑰輪換後無明文版本升級（Rewrap）與跨金鑰遷移。

---

## 0. 白話說明：這組 API 到底是在幹嘛的？

承接模組 01（銀行金庫大門）與模組 02（金庫裡的業務鑰匙），模組 03 就是**真正拿起那把業務鑰匙，開始替公司的日常敏感資料「上鎖」與「開鎖」**！

它專門用來保護**小體積（`<= 64 KiB`）的高敏感資料**，例如第三方 API Secret、OAuth Token、資料庫密碼、身分證字號或信用卡號（如果是幾十 MB 的大檔案，後續由模組 04 信封加密／串流 AEAD 負責）：

| API 動作 | 白話比喻 | 真實世界什麼時候會用到？ |
| :--- | :--- | :--- |
| **`POST /crypto/encrypt`** | 把資料放進防拆封套並貼上身分標籤（AAD） | 業務系統要存一筆資料庫密碼或用戶個資前，把明文送進來加密，拿到一串不綁廠商的 **`kms:v1:...`** 密文直接存進資料庫；鑰匙全程不離開 OpenBao。 |
| **`POST /crypto/decrypt`** | 核對封套沒被拆過＋身分標籤對得上才開鎖 | 業務系統要用該筆敏感資料時，把 `kms:v1:...` 密文連同這筆資料的身分標籤（如 `tenant`、`userId`）送進來驗明正身後還原明文；**若密文被偷搬去別人的帳號下，立刻拒絕解密**。 |
| **`POST /crypto/rewrap`** | 換新鎖升級封套，而且全程不偷看裡面的信件 | 公司規定每 90 天輪換金鑰（v1 → v2），批次任務只要把舊的 `kms:v1:...` 密文丟給 `/rewrap`，OpenBao 會在**金庫內部直接從 v1 換成 v2**，批次程式全程完全看不到明文！ |

---

## 1. 測試前準備與端點總覽

* **必要前置條件**：
  1. 到 **`01. Vault & Seal (Barrier)`** 確認金庫已解封（`GET /api/v1/kms/barrier/status` → `UNSEALED`）。
  2. 到 **`02. Key Lifecycle & BYOK`** 建立一把對稱加密金鑰（若尚未建立，請先呼叫 `POST /api/v1/kms/keys`）：
     ```json
     {
       "keyRef": "keys/orders-payment-kek",
       "purpose": "ENCRYPT_DECRYPT",
       "algorithm": "AES_256_GCM",
       "protectionLevel": "SOFTWARE",
       "deletionAllowed": false
     }
     ```
* **常用測試 Base64 明文速查**：
  * `"Hello KMS 03"` → `"SGVsbG8gS01TIDAz"`
  * `"oauth-secret-token-2026"` → `"b2F1dGgtc2VjcmV0LXRva2VuLTIwMjY="`
* **Swagger UI 端點清單**：
  1. `POST /api/v1/kms/crypto/encrypt` — 直接對稱加密（輸出 `kms:v1:...`）
  2. `POST /api/v1/kms/crypto/decrypt` — 直接對稱解密與 AAD 驗證
  3. `POST /api/v1/kms/crypto/rewrap` — 無明文密文版本升級／跨金鑰遷移

---

## 情境一：加密與解密（含隨機 Nonce 與 AAD 鍵序無關性驗證）

> **實際應用情境**：業務系統要加密租戶 `t01` 用戶 `u99` 的 OAuth Token。驗證：(1) 同一份明文加密兩次會產出完全不同的 `kms:v1:...` 密文（不會被猜出兩筆資料相同）；(2) 解密時即使 JSON 裡的 `aad` 欄位順序不同，只要內容相同就能精準還原。

### Step 1：第 1 次對稱加密
* **API**：`POST /api/v1/kms/crypto/encrypt`
* **Request Body**：
```json
{
  "keyRef": "keys/orders-payment-kek",
  "plaintextBase64": "SGVsbG8gS01TIDAz",
  "aad": {
    "tenant": "t01",
    "userId": "u99"
  }
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "encodedCiphertext": "kms:v1:<BASE64URL_CIPHERTEXT_1>",
  "keyRef": "keys/orders-payment-kek",
  "keyVersion": 1,
  "providerId": "openbao"
}
```
* **驗證重點**：`encodedCiphertext` 必以 `kms:v1:` 開頭（**不會**直接暴露 `vault:v1:`），請複製保存為 `<CIPHER_V1>`。

### Step 2：以完全相同的明文與 AAD 執行第 2 次加密
* **API**：`POST /api/v1/kms/crypto/encrypt`（Request Body 同 Step 1）
* **預期 HTTP 狀態碼**：`200 OK`
* **驗證重點**：新回傳的 `encodedCiphertext` 必與 `<CIPHER_V1>` **不相同**（每次加密皆使用全新隨機 Nonce）。

### Step 3：對 `<CIPHER_V1>` 執行解密（故意調換 `aad` 欄位順序）
* **API**：`POST /api/v1/kms/crypto/decrypt`
* **Request Body**：
```json
{
  "encodedCiphertext": "<CIPHER_V1>",
  "aad": {
    "userId": "u99",
    "tenant": "t01"
  }
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "plaintextBase64": "SGVsbG8gS01TIDAz",
  "keyRef": "keys/orders-payment-kek",
  "keyVersion": 1,
  "providerId": "openbao"
}
```
* **驗證重點**：`plaintextBase64` 精準還原為 `"SGVsbG8gS01TIDAz"`（`"Hello KMS 03"`）。

---

## 情境二：防密文替換（AAD 綁定）與防竄改驗證

> **實際應用情境**：假設惡意攻擊者入侵資料庫，把用戶 `u99` 的密文偷偷複製貼上到自己的帳號 `u88` 下，企圖騙系統解開別人的機密；或者任意改動密文的一個字元。驗證系統必定攔截並回傳 `INTEGRITY_CHECK_FAILED`。

### Case 2A：解密時帶入不同用戶的 AAD（密文替換攻擊）
* **API**：`POST /api/v1/kms/crypto/decrypt`
* **Request Body**：
```json
{
  "encodedCiphertext": "<CIPHER_V1>",
  "aad": {
    "tenant": "t01",
    "userId": "u88"
  }
}
```
* **預期 HTTP 狀態碼**：`400 Bad Request`
* **預期 Response JSON**：
```json
{
  "errorCode": "INTEGRITY_CHECK_FAILED",
  "message": "...",
  "retryable": false
}
```

### Case 2B：省略 AAD 或任意竄改密文最後一個字元
* **API**：`POST /api/v1/kms/crypto/decrypt`
* **Request Body**：將 `<CIPHER_V1>` 最後一個字元改掉（或移除 `aad`）
* **預期 HTTP 狀態碼**：`400 Bad Request`，`errorCode = "INTEGRITY_CHECK_FAILED"`。

---

## 情境三：金鑰輪換後「無明文暴露」版本升級（v1 → v2 Rewrap）

> **實際應用情境**：合規週期到了，將 `keys/orders-payment-kek` 輪換至第 2 版。接著用批次升級的思維呼叫 `/rewrap`，在**不取得明文**的情況下將歷史 `<CIPHER_V1>` 升級成 `<CIPHER_V2>`；最後調高金鑰 `minDecryptionVersion = 2` 淘汰 v1，確認舊密文失效而升級後的新密文可正常解密！

### Step 1：到模組 02 輪換金鑰至 v2
* **API**：`POST /api/v1/kms/keys/rotate`
* **Request Body**：`{ "keyRef": "keys/orders-payment-kek" }`
* **預期**：`200 OK`，`latestVersion = 2`。

### Step 2：呼叫 `/rewrap` 進行同金鑰無明文升級（不填 `targetKeyRef`）
* **API**：`POST /api/v1/kms/crypto/rewrap`
* **Request Body**：
```json
{
  "encodedCiphertext": "<CIPHER_V1>",
  "aad": {
    "tenant": "t01",
    "userId": "u99"
  }
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "encodedCiphertext": "kms:v1:<BASE64URL_CIPHERTEXT_V2>",
  "keyRef": "keys/orders-payment-kek",
  "previousKeyVersion": 1,
  "newKeyVersion": 2,
  "providerId": "openbao",
  "plaintextExposed": false
}
```
* **驗證重點**：`previousKeyVersion = 1`、`newKeyVersion = 2`。
  * 若為**無額外 AAD 密文**（或 `in-memory` 引擎），會直接走底層原生 `/rewrap`，回傳 **`plaintextExposed = false`**（全程零明文離開 OpenBao）。
  * 若在 **OpenBao 2.6.6** 上對**含 AAD 密文**執行 Rewrap（因 OpenBao 2.6.6 `/transit/rewrap` 尚未開放 `associated_data` 參數），應用層會自動於受控記憶體解密重加密並立即清零，同時誠實回傳 **`plaintextExposed = true`**。
  * 請記下升級後的 `<CIPHER_V2>`。

### Step 3：到模組 02 調高最低解密門檻 `minDecryptionVersion = 2`
* **API**：`PUT /api/v1/kms/keys/version-policy`
* **Request Body**：`{ "keyRef": "keys/orders-payment-kek", "minDecryptionVersion": 2 }`
* **預期**：`200 OK`。

### Step 4：驗證舊 `<CIPHER_V1>` 已拒解，而升級後的 `<CIPHER_V2>` 正常還原明文
1. `POST /api/v1/kms/crypto/decrypt` 帶入 `<CIPHER_V1>` → 預期 **`409 Conflict`**（`KEY_VERSION_UNUSABLE`）。
2. `POST /api/v1/kms/crypto/decrypt` 帶入 `<CIPHER_V2>` 與原 `aad` → 預期 **`200 OK`**，`plaintextBase64 = "SGVsbG8gS01TIDAz"`，`keyVersion = 2`。

---

## 情境四：跨金鑰遷移（Cross-Key Rewrap）

> **實際應用情境**：業務拆分或租戶獨立隔離，需要將原本用 `keys/orders-payment-kek` 加密的密文安全遷移到另一把新金鑰 `keys/orders-vip-kek`。

### Step 1：先到模組 02 建立目標金鑰 `keys/orders-vip-kek`（`ENCRYPT_DECRYPT` / `AES_256_GCM`）

### Step 2：呼叫 `/rewrap` 並指定 `targetKeyRef`
* **API**：`POST /api/v1/kms/crypto/rewrap`
* **Request Body**：
```json
{
  "encodedCiphertext": "<CIPHER_V2>",
  "targetKeyRef": "keys/orders-vip-kek",
  "aad": {
    "tenant": "t01",
    "userId": "u99"
  }
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "encodedCiphertext": "kms:v1:<BASE64URL_MIGRATED>",
  "keyRef": "keys/orders-vip-kek",
  "previousKeyVersion": 2,
  "newKeyVersion": 1,
  "providerId": "openbao",
  "plaintextExposed": true
}
```
* **驗證重點**：`keyRef` 已切換為 `keys/orders-vip-kek`、`plaintextExposed = true`（明確誠實揭露跨金鑰遷移經過受控記憶體並已立即清零），拿 `<MIGRATED>` 呼叫 `/decrypt` 可完整還原 `"SGVsbG8gS01TIDAz"`。

---

## 情境五：異常與邊界條件測試清單（Negative Scenarios）

| 編號 | 測試情境 | 呼叫 API 與測試資料 | 預期 HTTP 狀態碼 | 預期 `errorCode` / `retryable` |
| :--- | :--- | :--- | :---: | :--- |
| **CRY-NEG-01** | 明文超過 64 KiB 上限（防呆引導用信封加密） | `POST /api/v1/kms/crypto/encrypt`<br>`plaintextBase64` 解碼超過 65,536 bytes | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
| **CRY-NEG-02** | 傳入非合法 Base64 明文 | `POST /api/v1/kms/crypto/encrypt`<br>`{"keyRef":"keys/orders-payment-kek","plaintextBase64":"!!!bad!!!"}` | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
| **CRY-NEG-03** | 拿非對稱簽章金鑰（如 Ed25519）執行對稱加密 | `POST /api/v1/kms/crypto/encrypt`<br>`keyRef` 指向 `ASYMMETRIC_SIGN` 金鑰 | `400 Bad Request` | `PURPOSE_MISMATCH`<br>`retryable: false` |
| **CRY-NEG-04** | 使用不存在的金鑰加密 | `POST /api/v1/kms/crypto/encrypt`<br>`{"keyRef":"keys/not-exists","plaintextBase64":"SGVsbG8="}` | `404 Not Found` | `KEY_NOT_FOUND`<br>`retryable: false` |
| **CRY-NEG-05** | 解密格式非 `kms:v1:` 開頭（例如直接塞入 `vault:v1:...`） | `POST /api/v1/kms/crypto/decrypt`<br>`{"encodedCiphertext":"vault:v1:raw"}` | `400 Bad Request` | `INTEGRITY_CHECK_FAILED`<br>`retryable: false` |
| **CRY-NEG-06** | 保險箱處於封存鎖定狀態（`SEALED`）執行加解密 | 先執行模組 01 `/seal`，再呼叫 `/crypto/encrypt` | `423 Locked` | `BARRIER_SEALED`<br>`retryable: false` |
| **CRY-NEG-07** | 跨引擎密文解密（如拿 `in-memory` 密文丟給 `openbao` 模式） | `POST /api/v1/kms/crypto/decrypt` | `404 Not Found` | `PROVIDER_NOT_FOUND`<br>`retryable: false` |
