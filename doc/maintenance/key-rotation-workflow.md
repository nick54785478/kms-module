# KMS 金鑰替換與輪換標準作業流程（含 API 呼叫順序）

> **文件定位**：實務維運與系統整合指南（Runbook），完整說明在本 KMS 系統中進行「金鑰替換／輪換」的 4 種標準情境、確切 REST API 呼叫順序、請求範例、快取連動機制與可逆／不可逆風險邊界。  
> **適用模組**：模組 01（[BarrierController](../../src/main/java/com/kms/module/presentation/controller/BarrierController.java)）、模組 02（[KeyLifecycleController](../../src/main/java/com/kms/module/presentation/controller/KeyLifecycleController.java)）、模組 03（[SymmetricCryptoController](../../src/main/java/com/kms/module/presentation/controller/SymmetricCryptoController.java)）、模組 04（[EnvelopeCryptoController](../../src/main/java/com/kms/module/presentation/controller/EnvelopeCryptoController.java)）、模組 05（[AsymmetricCryptoController](../../src/main/java/com/kms/module/presentation/controller/AsymmetricCryptoController.java)）、模組 06（[MacAndRandomController](../../src/main/java/com/kms/module/presentation/controller/MacAndRandomController.java)）。

---

## 0. 先分辨：你要替換的是哪一種金鑰？

實務上「替換金鑰」常會混淆成 4 種截然不同的操作，請先依需求對號入座：

| 情境 | 目的與典型場景 | 是否需重加密歷史資料？ | 對應核心 API |
| :--- | :--- | :--- | :--- |
| **情境 A：業務金鑰定期輪換**（最常用） | 合規要求每 90 天換新版本（同把金鑰 `v1 → v2`），**服務零停機** | 過渡期不用；要淘汰 `v1` 前再批次升級 | `POST /keys/rotate` → `POST /crypto/rewrap` → `PUT /keys/version-policy` → `POST /keys/trim` |
| **情境 B：跨金鑰替換／換演算法** | 舊金鑰改名、更換演算法（如 AES → ChaCha20）或業務整併，汰除舊金鑰 | **需要**（把舊金鑰密文轉移至新金鑰） | `POST /keys` → `POST /crypto/rewrap`（指定 `targetKeyRef`）→ `PUT /keys/deletion-protection` → `POST /keys/purge` |
| **情境 C：BYOK 自有金鑰換版** | 客戶離線產生新版金鑰送入 KMS 取代舊版（`allowRotation=false`） | 與情境 A 相同 | `POST /keys/import`（同 `keyRef`）→ Rewrap → `PUT /keys/version-policy` → `POST /keys/trim` |
| **情境 D：金庫大門換鎖（Rekey）** | 持有解封分片的主管離職，須更換 Shamir 分片規則 | **完全不需要**（只換大門鎖，不影響業務密文） | `POST /barrier/rekey` |

---

## 1. 情境 A：業務金鑰定期輪換（同金鑰升版 `v1 → v2`，零停機）

這是最標準、最常執行的流程。其核心原則是 **「先升版 → 並存過渡 → 批次升級歷史密文 → 軟停用觀察（可回滾） → 永久裁剪（不可逆）」**。

### 1.1 整體流程圖

```mermaid
flowchart TD
    S1["1. 檢查金庫狀態<br/>GET /api/v1/kms/barrier/status"] --> S2["2. 查詢金鑰現況<br/>GET /api/v1/kms/keys/detail"]
    S2 --> S3["3. 執行版本輪換 (v1 → v2)<br/>POST /api/v1/kms/keys/rotate<br/>(自動清零本地 DEK/公鑰快取)"]
    S3 --> S4["4. 過渡期：新資料自動用 v2<br/>批次升級歷史 v1 資料<br/>(依用途呼叫 rewrap / open+seal / 發布新公鑰)"]
    S4 --> S5["5. 軟停用 v1 (可回滾觀察期)<br/>PUT /api/v1/kms/keys/version-policy<br/>minDecryptionVersion = 2"]
    S5 --> Q{"觀察期內是否還有<br/>v1 解密失敗告警？"}
    Q -- "有漏網舊資料" --> RB["緊急回滾：<br/>PUT /api/v1/kms/keys/version-policy<br/>minDecryptionVersion = 1"]
    RB --> S4
    Q -- "確認零殘留" --> S6["6. 永久抹除 v1 材料 (不可逆)<br/>POST /api/v1/kms/keys/trim<br/>minAvailableVersion = 2"]
```

### 1.2 逐步 API 呼叫順序與請求範例

#### Step 1：確認金庫處於解封狀態
* **API**：`GET /api/v1/kms/barrier/status`
* **預期結果**：`200 OK`，`"status": "UNSEALED"`。
  > 若為 `"SEALED"`，請先依 [01-vault-seal-test-scenarios.md](../testing/01-vault-seal-test-scenarios.md) 呼叫 `POST /api/v1/kms/barrier/unseal` 解封。

#### Step 2：盤點目前金鑰版本與組態
* **API**：`GET /api/v1/kms/keys/detail?keyRef=keys/orders-payment-kek`
* **目的**：確認替換前 `latestVersion`（例如 `1`）、`minDecryptionVersion`（例如 `1`）與 `imported` 狀態（若為 `imported = true` 且 `allowRotation = false`，請改走 [情境 C](#3-情境-cbyok-企業自有金鑰替換v1--v2)）。

#### Step 3：執行金鑰輪換（鑄造 `v2` 並自動清零快取）
* **API**：`POST /api/v1/kms/keys/rotate`
* **Request Body**：
```json
{
  "keyRef": "keys/orders-payment-kek"
}
```
* **預期結果**：`200 OK`，`latestVersion = 2`、`minDecryptionVersion = 1`、`cachesInvalidated = true`。
* **系統內部自動發生什麼事？**
  1. OpenBao Transit 產生全新 `v2` 金鑰材料，往後所有新請求（`encrypt` / `seal` / `sign` / `mac/sign`）立即改用 `v2`。
  2. `KeyLifecycleCommandService` 自動觸發本地安全快取清零（清零該金鑰之 DEK 快取與公鑰快取），確保業務端立刻感知新版。
  3. 因為 `minDecryptionVersion` 仍為 `1`，所有歷史 `v1` 密文依然可以正常解密，**線上服務完全零中斷**。

#### Step 4：過渡期 — 依金鑰用途升級歷史資料或同步公鑰

依你輪換的金鑰類型，執行對應的過渡動作：

* **類型 1：對稱直接加密金鑰（模組 03 — `ENCRYPT_DECRYPT`）**
  * 排程批次掃描資料庫內帶有舊版本之 `kms:v1:...` 密文，逐筆呼叫 **無明文重加密 API**：
  * **API**：`POST /api/v1/kms/crypto/rewrap`
  * **Request Body**：
    ```json
    {
      "encodedCiphertext": "kms:v1:<舊版 v1 密文>",
      "aad": {
        "tenantId": "t-001",
        "orderId": "ORD-2026-0001"
      }
    }
    ```
  * **說明**：省略 `targetKeyRef` 代表「同金鑰版本升級（`v1 → v2`）」。若原密文無 AAD，直接走 OpenBao 原生 `/transit/rewrap`（`plaintextExposed = false`，全程不暴露明文）；若含 AAD，由本模組執行受控重加密並於 `finally` 即時清零記憶體。取得新版 `encodedCiphertext` 後寫回業務資料庫。

* **類型 2：信封加密／大檔串流金鑰（模組 04 — `ENCRYPT_DECRYPT`）**
  * 輪換後本地 DEK 快取已自動清零，新呼叫 `POST /api/v1/kms/envelope/seal`（或 `/stream/seal`）會立刻向 OpenBao 申請由 `v2` KEK 包裹的新 DEK。
  * 若要徹底淘汰 `v1`，對既有歷史信封密文批次執行 `POST /api/v1/kms/envelope/open` → `POST /api/v1/kms/envelope/seal`（大檔則走 `/stream/open` → `/stream/seal`）重包成 `v2` 信封。

* **類型 3：非對稱簽章金鑰（模組 05 — `ASYMMETRIC_SIGN`）**
  * **API**：`GET /api/v1/kms/asymmetric/public-key?keyRef=keys/orders-invoice-sign&version=2`
  * 取得新版標準 X.509 PEM 公鑰並發布至外部驗章方（或 JWKS 端點），過渡期內同時保留 `v1` 與 `v2` 公鑰直到舊簽章／JWT 全部過期。

* **類型 4：HMAC 驗證金鑰（模組 06 — `MAC`）**
  * 新發出的訊息自動透過 `POST /api/v1/kms/mac/sign` 產出 `v2` HMAC；驗章端透過 `POST /api/v1/kms/mac/verify`（內含版本資訊）同時相容 `v1` 與 `v2` 直到所有舊訊息過期。

#### Step 5：軟停用舊版 `v1`（進入可回滾觀察期）
* **API**：`PUT /api/v1/kms/keys/version-policy`
* **Request Body**：
```json
{
  "keyRef": "keys/orders-payment-kek",
  "minDecryptionVersion": 2,
  "minEncryptionVersion": 2
}
```
* **預期結果**：`200 OK`，`minDecryptionVersion = 2`、`minEncryptionVersion = 2`、`cachesInvalidated = true`。
* **為何要先做 Step 5 而不是直接 Trim？**
  * 此步驟會讓所有仍試圖使用 `v1` 解密的請求立刻回傳 `409 Conflict`（`KEY_VERSION_UNUSABLE`），幫你抓出漏網之魚。
  * **此時 `v1` 材料仍在 OpenBao 裡沒有刪除**！如果告警發現還有遺漏的歷史表未升級，可以立刻再呼叫一次 `PUT /api/v1/kms/keys/version-policy` 把 `minDecryptionVersion` 調回 `1` 完成**秒級回滾**。

#### Step 6：永久裁剪抹除 `v1` 金鑰材料（⚠️ 不可逆）
* **時機**：觀察期（建議至少 24 小時～7 天）確認零 `v1` 解密錯誤後執行。
* **API**：`POST /api/v1/kms/keys/trim`
* **Request Body**：
```json
{
  "keyRef": "keys/orders-payment-kek",
  "minAvailableVersion": 2
}
```
* **預期結果**：`200 OK`，`minAvailableVersion = 2`、`cachesInvalidated = true`。
* **最終驗證**：呼叫 `GET /api/v1/kms/keys/detail?keyRef=keys/orders-payment-kek`，確認 `versions` 清單中 `version = 1` 的 `available = false`、`version = 2` 的 `available = true`。

---

## 2. 情境 B：跨金鑰替換（`keyA → keyB`，換演算法或汰除整把舊金鑰）

當你需要將業務從 `keys/orders-payment-kek` 完全切換到另一把全新金鑰（例如換成 `CHACHA20_POLY1305` 或搬遷到新命名 `keys/orders-payment-kek-2026`）時，依以下 5 步執行：

```mermaid
sequenceDiagram
    participant Ops as 維運／遷移排程
    participant KMS as kms-module API
    participant DB as 業務資料庫

    Ops->>KMS: 1. POST /api/v1/kms/keys (建立新金鑰 keyB)
    Note over Ops,DB: 2. 應用服務切換：新寫入改用 keyB 加密
    loop 批次掃描舊密文
        Ops->>DB: 讀取舊密文 (keyA)
        Ops->>KMS: 3. POST /api/v1/kms/crypto/rewrap (帶 targetKeyRef = keyB)
        KMS-->>Ops: 回傳新密文 (keyB)
        Ops->>DB: 原子更新為新密文
    end
    Ops->>KMS: 4. PUT /api/v1/kms/keys/deletion-protection (舊金鑰 keyA 設 deletionAllowed=true)
    Ops->>KMS: 5. POST /api/v1/kms/keys/purge (舊金鑰 keyA 設 confirmPurge=true)
```

### 確切 API 呼叫順序

1. **建立新金鑰 `keyB`**：
   * `POST /api/v1/kms/keys`
   ```json
   {
     "keyRef": "keys/orders-payment-kek-2026",
     "purpose": "ENCRYPT_DECRYPT",
     "algorithm": "CHACHA20_POLY1305",
     "protectionLevel": "SOFTWARE",
     "deletionAllowed": false
   }
   ```
2. **業務寫入切換**：將應用程式設定中的加密目標 `keyRef` 改為 `keys/orders-payment-kek-2026`（讀取解密時 `kms:v1:...` 密文內建來源 `keyRef` 與版本，或由 `decrypt` 自動辨識）。
3. **批次跨金鑰重加密**：
   * `POST /api/v1/kms/crypto/rewrap`（關鍵：填寫 **`targetKeyRef`**）
   ```json
   {
     "encodedCiphertext": "kms:v1:<舊 keyA 密文>",
     "targetKeyRef": "keys/orders-payment-kek-2026",
     "aad": {
       "tenantId": "t-001",
       "orderId": "ORD-2026-0001"
     }
   }
   ```
   > 系統會自動以 `keyA` 解開 → 驗證 AAD → 以 `keyB` 重加密 → 立即清零記憶體中的明文，回傳新密文與 `plaintextExposed = true`。
4. **解鎖舊金鑰刪除保護（雙重防誤刪第 1 關）**：
   * 確認全系統已無任何 `keyA` 密文後呼叫 `PUT /api/v1/kms/keys/deletion-protection`：
   ```json
   {
     "keyRef": "keys/orders-payment-kek",
     "deletionAllowed": true
   }
   ```
5. **永久銷毀舊金鑰（⚠️ 不可逆，雙重防誤刪第 2 關）**：
   * `POST /api/v1/kms/keys/purge`
   ```json
   {
     "keyRef": "keys/orders-payment-kek",
     "confirmPurge": true
   }
   ```

---

## 3. 情境 C：BYOK 企業自有金鑰替換（`v1 → v2`）

當金鑰是以 `POST /api/v1/kms/keys/import` 匯入且設定 `allowRotation = false` 時，**不能**呼叫 `POST /api/v1/kms/keys/rotate`（系統會阻擋並回傳 `400 INVALID_ARGUMENT`），改由以下順序替換：

1. **檢查金鑰現況**：`GET /api/v1/kms/keys/detail?keyRef=keys/partner-bank-byok`（確認 `imported = true`、`latestVersion = 1`）。
2. **匯入客戶提供的新版金鑰材料（自動遞增為 `v2`）**：
   * `POST /api/v1/kms/keys/import`
   ```json
   {
     "keyRef": "keys/partner-bank-byok",
     "purpose": "ENCRYPT_DECRYPT",
     "algorithm": "AES_256_GCM",
     "rawMaterialBase64": "<客戶提供的新版 32-byte Base64 金鑰>",
     "allowRotation": false
   }
   ```
   * 系統自動向 OpenBao 取得 Wrapping Public Key，以 RFC 5649 AES-KWP + RSA-OAEP-SHA256 包裹送入，回傳 `importedVersion = 2` 並立即清零記憶體與本地快取。
3. **後續過渡與收尾**：與 [情境 A 的 Step 4 ～ Step 6](#step-4過渡期--依金鑰用途升級歷史資料或同步公鑰) 完全相同（批次 `rewrap` → `PUT /keys/version-policy` 軟停用 `v1` → 觀察無誤後 `POST /keys/trim` 永久抹除 `v1`）。

---

## 4. 情境 D：金庫大門換鎖（更換 OpenBao 解封分片 — `Rekey`）

當持有 Shamir Unseal 分片的主管離職，或需要調整開門門檻（例如 `3-of-5` 改為 `2-of-3`）時：

> **重點**：此操作只更換保護 Root Key 的外部解封分片，**完全不會異動任何業務金鑰，也不需要重加密任何歷史資料**。

### 確切 API 呼叫順序
1. **確認金庫為解封狀態**：`GET /api/v1/kms/barrier/status` → 必須為 `"status": "UNSEALED"`（若為 `SEALED` 會回傳 `423 BARRIER_SEALED`）。
2. **執行線上升級換鎖**：
   * `POST /api/v1/kms/barrier/rekey`
   ```json
   {
     "secretShares": 3,
     "secretThreshold": 2
   }
   ```
   * 回傳 `200 OK` 與全新 `newUnsealShares`（舊分片立即永久作廢，線上服務維持 `UNSEALED` 不中斷）。
3. **離線分發保存**：立即將 `newUnsealShares` 分發給 3 位新保管人並銷毀舊分片紀錄。
4. **（選配）維護視窗驗證演練**：
   * `POST /api/v1/kms/barrier/seal`（封存）→ 依序呼叫 `POST /api/v1/kms/barrier/unseal` 提交 2 份新分片確認可順利解封回 `UNSEALED`。

---

## 5. 可逆性與緊急止血速查表（維運護欄）

執行替換前務必確認每一個 API 的可逆程度：

| API 端點 | 動作 | 是否可回滾？ | 失敗／誤操作補救方式 |
| :--- | :--- | :---: | :--- |
| `POST /api/v1/kms/keys/rotate` | 鑄造新版本（`v1 → v2`） | 🟢 **安全無破壞** | `v1` 仍可用於解密，無需回滾 |
| `POST /api/v1/kms/crypto/rewrap` | 密文升級為新版／新金鑰 | 🟢 **安全無破壞** | 原舊密文仍可由舊版解密（尚未 Trim 前） |
| `PUT /api/v1/kms/keys/version-policy` | 調高 `minDecryptionVersion` 軟停用舊版 | 🟡 **可立即回滾** | 再次呼叫 `PUT /version-policy` 把 `minDecryptionVersion` 調回舊版即可 |
| `PUT /api/v1/kms/keys/deletion-protection` | 開啟／關閉 `deletionAllowed` 刪除保護鎖 | 🟡 **可立即回滾** | 在尚未呼叫 `POST /purge` 前，隨時可再設回 `false` 上鎖 |
| `POST /api/v1/kms/keys/trim` | 永久裁剪抹除舊版金鑰材料 | 🔴 **不可逆** | 無法復原！執行前必經軟停用觀察期與備份確認 |
| `POST /api/v1/kms/keys/purge` | 永久刪除整把業務金鑰 | 🔴 **不可逆** | 無法復原！所有尚未遷移的密文將永久無法解密 |
| `POST /api/v1/kms/barrier/rekey` | 更換金庫大門解封分片 | 🔴 **舊分片不可逆作廢** | 務必當場保存回傳的 `newUnsealShares` |

### 懷疑金鑰外洩時的「緊急應變順序」
1. **整座金庫遭入侵（最高風險）**：立即呼叫 `POST /api/v1/kms/barrier/seal` 瞬間切斷所有加解密並清零記憶體快取。
2. **單一業務金鑰某版本外洩**：
   * 立即 `POST /api/v1/kms/keys/rotate` 升版讓新資料馬上脫離外洩版本；
   * 緊急排程批次 `POST /api/v1/kms/crypto/rewrap` 搶救既有密文；
   * 確認搶救完畢立刻 `PUT /api/v1/kms/keys/version-policy` 封鎖外洩版本 → `POST /api/v1/kms/keys/trim` 永久抹除。
