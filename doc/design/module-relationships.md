# KMS 模組關係與運作全景（01 保險箱 vs. 02 金鑰生命週期 vs. 03~06 加解密運算）

> **架構總覽**：[kms-module-architecture.md](./kms-module-architecture.md)  
> **業務功能總覽**：[module-breakdown.md](./module-breakdown.md)  
> **閱讀對象**：新加入開發者、QA 測試人員、維運與架構審閱者。本文件用白話與架構雙重視角，說明「金庫大門（01）」、「業務金鑰（02）」與「日常加解密（03~06）」之間的連動關係與職責切分。

---

## 1. 一句話看懂三層關係（銀行大金庫比喻）

| 模組層級 | 銀行金庫比喻 | 管什麼？ | 誰來操作？ | 操作頻率 |
| :--- | :--- | :--- | :--- | :--- |
| **01. 金鑰保險箱與解封（Vault & Seal）** | **整座銀行大金庫的大門與門鎖** | 整套 KMS 是否啟動、開門營業、緊急上鎖、主管離職換門鎖 | 維運主管 / 資安長（Operator） | 極低（裝機、重開機、資安事故、人員異動） |
| **02. 金鑰生命週期與匯入（Key Lifecycle）** | **鎖在金庫裡的每一把業務鑰匙** | 建立用途專屬的業務金鑰、每季輪換新版本（`v1 → v2`）、淘汰舊版、匯入外部金鑰（BYOK） | 平台管理員 / 租戶開通流程（Key Admin） | 中低（新服務上線、定期輪換、舊版退役） |
| **03~06. 密碼學核心能力（Crypto / Envelope / Sign / MAC）** | **拿金庫裡的鑰匙辦日常業務** | 加密個資、大檔案串流加密、簽發 JWT、計算與驗證 HMAC、產生安全亂數 | 各業務微服務（訂單、會員、認證系統） | 極高（每秒數百～數萬次） |

---

## 2. 階層結構與保護關係圖

```mermaid
flowchart TB
    subgraph L1["01. 金鑰保險箱與解封管理 (Vault & Seal) — 管『整座金庫大門』"]
        Shares["Shamir 解封分片 (例: 5 份取 3 份)"]
        RootKey["總根金鑰 Root Key (僅解封後駐留 OpenBao 記憶體)"]
        Shares -->|"湊齊門檻解開"| RootKey
    end

    subgraph L2["02. 金鑰生命週期與匯入管理 (Key Lifecycle) — 管『裡面的每把業務金鑰』"]
        K1["keys/user-pii (ENCRYPT_DECRYPT: v1, v2)"]
        K2["keys/jwt-auth (ASYMMETRIC_SIGN: v1, v2)"]
        K3["keys/webhook-mac (MAC: v1)"]
        K4["keys/partner-byok (BYOK 外部匯入: v1)"]
    end

    subgraph L3["03~06. 日常密碼學業務能力 — 『使用業務金鑰工作』"]
        U1["03. 對稱加解密 / Rewrap"]
        U2["04. 信封加密 (DEK 快取) / 大檔案串流"]
        U3["05. 數位簽章 / 本地公鑰驗章"]
        U4["06. HMAC 驗證 / 安全隨機數"]
    end

    RootKey -->|"底層加密保護所有業務金鑰材料"| L2
    K1 --> U1
    K1 --> U2
    K2 --> U3
    K3 --> U4
```

---

## 3. 01 與 02 之間的四大實質連動機制

### 3.1 前置門禁關係（Gatekeeper：大門沒開，誰都碰不到金鑰）

**01 的狀態直接決定 02（與 03~06）是否允許運作**：

| 01 保險箱當前狀態 | 02 金鑰操作結果（建鑰／查詢／輪換／匯入／清除） | 對應 HTTP 狀態碼與錯誤碼 |
| :--- | :--- | :--- |
| **`UNINITIALIZED`**（尚未啟用） | 全部拒絕 | `409 Conflict` / `BARRIER_UNINITIALIZED` |
| **`SEALED`**（上鎖中，含重開機預設狀態） | 全部拒絕 | `423 Locked` / `BARRIER_SEALED` |
| **`UNSEALED`**（已開門運作中） | 正常放行 | `200 OK` / `201 Created` |

### 3.2 雙層根鑰隔離（01 換大門鎖，不影響 02 任何業務金鑰）
* **01 的 Shamir 分片**只用來加密包裹「總根金鑰（Root Key）」。
* **02 的所有業務金鑰**（以及底下所有版本 `v1, v2, ...`）則是由「總根金鑰」加密保存於 OpenBao 儲存層。
* **帶來的關鍵好處**：當持有分片的主管離職，對 **01** 執行 `rekey` 更換大門分片時，**02 裡面所有的業務金鑰、歷史版本與業務資料庫中既有的密文完全不受影響，零停機、免重加密**。

### 3.3 緊急止血與記憶體快取聯動（Seal Cascade）
* 正常運作時，**04 信封加密**與 **05 驗章**會在 Java 本地 Caffeine 快取中短暫保留由 **02 金鑰**派生的 DEK 與公鑰以提升效能。
* 一旦 **01** 執行緊急封存（`POST /api/v1/kms/barrier/seal`）：
  1. 鎖定底層 OpenBao 保險箱（阻斷所有 **02** 與 **03~06** 新請求）。
  2. 同步聯動 `CacheCleanerPort.clearAll()`，瞬間清零（Zeroize）Java 記憶體中所有已快取的明文 DEK 與公鑰。
* 當 **02** 執行金鑰輪換（`rotate`）、調高解密門檻（`updateConfig`）、裁剪（`trim`）或清除（`purge`）時，亦會針對該把金鑰前綴呼叫 `CacheCleanerPort.invalidateByPrefix(keyRef)`，確保舊快取即時失效。

### 3.4 權限分離（Separation of Duties：為什麼不合併成同一個模組？）
在資安治理與合規標準（ISO 27001 / PCI-DSS / SOC2）下，這三層權限必須嚴格隔離：
* **維運主管（01）**：可以決定系統開門／關門／換門鎖，但平常**不應該**隨意建立或刪除業務金鑰，也不該能解密客戶資料。
* **金鑰管理員（02）**：可以為新業務建金鑰、輪換版本、管理金鑰生命週期，但**不應該**能自行解封整座金庫，也不一定要擁有解密業務明文的權限。
* **業務系統（03~06）**：只能拿指定的 `keyRef` 做加解密／簽章，**絕對不能**刪金鑰、輪換或封存整個 KMS。

透過將 **01** 與 **02** 切分成獨立的 `UseCase` 介面與 `Controller`，在依賴注入（SDK 模式）或權限控管（未來微服務模式）階段就能天然落實最小權限原則。

---

## 4. 標準操作時間軸範例（從零到上線運作）

```mermaid
sequenceDiagram
    participant Op as 維運主管 (01)
    participant Admin as 平台管理員 (02)
    participant App as 業務系統 (03~06)

    Note over Op: 【階段一：開金庫大門】
    Op->>Op: 01. initialize(5, 3) 首次啟用取得 5 份分片
    Op->>Op: 01. unseal() 湊齊 3 份分片打開金庫 (UNSEALED)

    Note over Admin: 【階段二：配置業務金鑰】
    Admin->>Admin: 02. createKey("keys/user-pii", AES_256_GCM) 建立 v1
    Admin->>Admin: 02. createKey("keys/jwt-auth", ED25519) 建立 v1

    Note over App: 【階段三：日常業務運作】
    App->>App: 04. seal("keys/user-pii", 會員個資) 加密寫入 DB
    App->>App: 05. sign("keys/jwt-auth", JWT) 簽發登入 Token

    Note over Admin: 【階段四：定期輪換金鑰 (零停機)】
    Admin->>Admin: 02. rotateKey("keys/user-pii") 產生 v2 並清舊快取
    App->>App: 新資料用 v2 加密，舊資料仍可用 v1 解密

    Note over Op: 【階段五：突發資安事故止血】
    Op->>Op: 01. seal() 一鍵封存並清零所有本地快取
    Note over Admin,App: 02 與 03~06 全部立即阻斷 (423 Locked)
```
