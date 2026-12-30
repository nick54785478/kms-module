# KEK 與 DEK 雙層金鑰架構知識手冊（KEK & DEK Guide）

> **文件定位**：本文件專注講透企業級 KMS 與信封加密最核心的兩個角色——**KEK（Key Encryption Key，金鑰加密金鑰）**與 **DEK（Data Encryption Key，資料加密金鑰）**——包含白話比喻、全方位對照、為什麼要分兩層、完整加解密互動流程、DEK 三種壽命策略與常見疑問 FAQ。  
> **關聯知識**：[五層金鑰階層與生命週期](./key-hierarchy-and-lifecycle-guide.md) ｜ [資料加解密模式與機制](./encryption-patterns-guide.md) ｜ [AAD 額外認證資料手冊](./aad-guide.md)  
> **本系統實作規格**：[04-envelope-and-stream-encryption.md](../design/modules/04-envelope-and-stream-encryption.md) ｜ [三大加解密模式實作規格](../design/specs/encryption-modes-comparison.md)

---

## 1. 一分鐘白話看懂：什麼是 KEK 與 DEK？

用一句話先抓住兩者的分工：
* **DEK（Data Encryption Key，資料加密金鑰／工作鑰匙）**：真正拿去**加密業務資料**（個資、訂單、檔案）的鑰匙。
* **KEK（Key Encryption Key，金鑰加密金鑰／母鑰）**：專門用來**加密「DEK」這把鑰匙本身**的母鑰，永遠鎖在 KMS 金庫裡絕不離開。

### 生活化比喻：大金庫母鑰 ＋ 小盒子工作鑰匙
想像你要安全寄送 100 萬份機密合約（每一份都很厚重）：
1. 你不必把 100 萬份厚重合約全部扛進銀行總行金庫上鎖。
2. 相反地，你請銀行金庫給你一把**臨時小鐵箱鑰匙（明文 DEK）**，以及一個**已經用銀行母鑰鎖好的小盒子（密文 DEK，裡面裝著這把臨時鑰匙的備份）**。
3. 你在自己辦公室用臨時鑰匙（明文 DEK）飛快鎖好合約，接著立刻把臨時鑰匙**銷毀（記憶體清零）**，只把「**鎖好的合約 ＋ 上鎖的小盒子（密文 DEK）**」存進資料庫。
4. 未來要看合約時，只需把小小的「上鎖小盒子（密文 DEK）」拿回銀行金庫，請銀行用**母鑰（KEK）**打開取出臨時鑰匙（明文 DEK），回來辦公室解開合約後再立即銷毀臨時鑰匙。

### KEK vs DEK 全方位對照表

| 比較維度 | KEK（Key Encryption Key，母鑰） | DEK（Data Encryption Key，資料金鑰） |
| :--- | :--- | :--- |
| **中文別稱** | 金鑰加密金鑰 / 主業務金鑰 / 包裹金鑰 | 資料加密金鑰 / 工作金鑰（Data Key） |
| **加密對象** | **加密 DEK**（或極小型敏感文字） | **直接加密業務資料**（個資、JSON、大檔案） |
| **存放位置** | **永久留存於 KMS（如 OpenBao / HSM）內部** | 明文僅暫存於應用端記憶體；**密文 DEK** 隨資料存入信封／資料庫 |
| **會不會離開 KMS？** | **❌ 永不匯出、永不離開金庫** | ✅ 簽發時以受控方式短暫給應用端，用畢立刻覆寫清零 |
| **由誰保護它？** | 由金庫底層 **Barrier Keyring ➔ Root Key ➔ Shamir 分片**保護 | 落盤前必由 **KEK 加密包裹**為 `encryptedDek` |
| **生命週期與數量** | 數量少（依業務線切分，數把～數十把）、壽命長（定期輪換 `v1 -> v2`） | 數量多、壽命短（大檔每檔一把；高併發受三維快取上限控制） |
| **誰負責執行加解密？** | KMS / OpenBao 引擎 | 應用程式本地 CPU（JDK JCA / AES-NI / Google Tink） |

---

## 2. 為什麼要拆成 KEK ＋ DEK？四大核心理由

1. **突破網路瓶頸與檔案大小上限**：  
   若直接把 500 MB 報表或每秒 5,000 筆訂單全丟給遠端 KMS 加密，網路與 KMS 伺服器都會直接癱瘓；拆成 KEK ＋ DEK 後，KMS 只需處理短短 **32 bytes（256-bit）** 的 DEK，海量資料全在應用端本地微秒級完成加密。
2. **大幅降低金鑰輪換（Rotation）成本**：  
   當合規要求每季輪換母鑰（KEK `v1 -> v2`）時，若原本有 10 TB 的加密影像檔，你**完全不需要重加密 10 TB 的檔案本體**——只需把檔案開頭短短幾十 bytes 的「密文 DEK」改由新 KEK `v2` 重新包裹即可！
3. **縮小單點外洩的爆炸半徑（Blast Radius）與控制 Nonce 上限**：  
   AES-256-GCM 同一把金鑰搭配隨機 96-bit Nonce 存在 $2^{32}$ 次的生日碰撞界線。透過短壽命 DEK 輪替，既把 Nonce 碰撞機率壓到趨近於零，也確保即使極端情況下某把 DEK 遭記憶體側錄，受影響的也僅限該 DEK 保護的那一小批資料或單一檔案。
4. **權責分離與防竄改安全不變量**：  
   KEK 鎖在金庫內受嚴格 RBAC 與稽核保護；業務資料庫即使整顆被偷，裡頭只有「密文資料 ＋ 被 KEK 鎖死的密文 DEK」，攻擊者沒有 KMS 權限什麼也解不開。

---

## 3. KEK 與 DEK 的完整協作流程（加密 vs 解密）

```mermaid
sequenceDiagram
    participant App as 業務應用程式 (本地記憶體)
    participant KMS as KMS / OpenBao 金庫 (持有 KEK)
    participant DB as 業務資料庫 / 檔案儲存

    Note over App,DB: 【加密流程：Seal】
    App->>KMS: 1. 請以 KEK (keys/orders-payment-kek) 產生一把新 DEK
    Note over KMS: 產生隨機 256-bit 明文 DEK，<br/>並用 KEK 最新版加密產出 encryptedDek
    KMS-->>App: 2. 回傳 { 明文 DEK, encryptedDek, keyVersion }
    Note over App: 3. 在本地用「明文 DEK」+ AES-256-GCM 加密業務資料<br/>4. 立即清零「明文 DEK」（Arrays.fill 0x00）
    App->>DB: 5. 寫入最終信封：[標頭(含 keyVersion + encryptedDek) + 資料密文]

    Note over App,DB: 【解密流程：Open】
    App->>DB: 1. 讀出信封，拆出標頭內的 keyVersion 與 encryptedDek
    App->>KMS: 2. 請以 KEK 對應版本解開 encryptedDek
    Note over KMS: 驗證 KEK 權限、版本門檻與保險箱狀態
    KMS-->>App: 3. 還原回傳「明文 DEK」
    Note over App: 4. 在本地用「明文 DEK」驗證 BoundAAD 並解密資料<br/>5. 立即清零「明文 DEK」
```

> **鐵律提醒**：落盤到資料庫或檔案裡的永遠是 **`encryptedDek`（密文 DEK）**，**絕對不能**把 `plaintextDek`（明文 DEK）存進資料庫、寫進 Log 或塞進 Redis！

---

## 4. 實務中 DEK 的三種生命週期策略

並非每種場景都要用同一種 DEK 管理方式，企業系統通常依資料特性分成三種策略：

| 策略 | 做法 | 適用場景 | 優缺點取捨 |
| :--- | :--- | :--- | :--- |
| **策略 A：每筆／每檔獨立一次性 DEK（不快取）** | 每次加密都向 KMS 申請一把全新 DEK，加密完立刻記憶體清零 | **大檔案串流加密**（PDF、影音、冷備份）、極高敏感單筆機密 | 安全隔離度最高（每檔獨立金鑰）；每份檔案僅多 1 次 KMS 請求，對大檔幾乎零成本 |
| **策略 B：三維安全快取 DEK（Data Key Caching）** | 加密端將 DEK 暫存本地快取，嚴格受 **TTL / 最大筆數 / 最大位元組** 三重配額控制，觸頂或輪換／封存／關機時立刻覆寫清零；**解密端不快取** | **高併發中小型資料**（會員個資、訂單、高頻交易紀錄） | 兼顧數千 TPS 本地微秒效能與安全性（詳見 [加密模式手冊 §3.2](./encryption-patterns-guide.md#32-核心機制解析)） |
| **策略 C：不產生 DEK，直接用 KEK 加密** | 直接將明文送進 KMS 用 KEK 加密（不走信封） | **極小型低頻敏感資料**（`<= 64 KiB`，如 API Secret、OAuth Token） | 架構最單純，且支援 KMS 原生「零明文 `/rewrap`」換鑰 |

---

## 5. 在本專案（`kms-module`）中的實際對應

| 概念 | 在本專案的具體表現 | 對應程式碼／模組 |
| :--- | :--- | :--- |
| **KEK** | 透過模組 02 建立的邏輯對稱金鑰（如 `keys/orders-payment-kek`），金鑰材料永久留在 OpenBao Transit，非機密中繼資料同步於 MySQL `kms_key_catalog` | [KeyLifecycleCommandService.java](../../src/main/java/com/kms/module/application/service/key/KeyLifecycleCommandService.java) |
| **DEK 簽發與解包** | 透過 `DataKeyGeneratorPort` 呼叫 OpenBao `/v1/transit/datakey/plaintext/:key`（簽發）與 `/v1/transit/decrypt/:key`（解包） | [OpenBaoDataKeyGeneratorAdapter.java](../../src/main/java/com/kms/module/infrastructure/adapter/envelope/OpenBaoDataKeyGeneratorAdapter.java) |
| **DEK 三維快取與清零** | 由 Caffeine 管理（預設 `5m` / `1,000 筆` / `64 MiB`），透過 `RemovalListener` 與 `SecretBytes` 在驅逐、輪換、封存與關機時強制覆寫為 `0x00` | [CaffeineDekCacheProviderAdapter.java](../../src/main/java/com/kms/module/infrastructure/adapter/envelope/CaffeineDekCacheProviderAdapter.java) ｜ [SecretBytes.java](../../src/main/java/com/kms/module/application/shared/security/SecretBytes.java) |
| **密文 DEK 封裝** | 寫入 `kms:v1:` 模式 `0x02` 信封標頭或 `KMSS` 串流檔頭，並納入 `BoundAAD` 受內層 AEAD 防竄改保護 | [KmsEnvelopeCodec.java](../../src/main/java/com/kms/module/application/shared/security/KmsEnvelopeCodec.java) |

---

## 6. 常見疑問速解（FAQ）

* **Q1：把「密文 DEK」跟「密文資料」放在同一筆資料庫紀錄裡，這樣安全嗎？**  
  **非常安全。** 因為「密文 DEK」已經被鎖在金庫裡的 KEK 強加密過了，對沒有 KMS 權限的攻擊者而言就是一串無法破解的亂碼；這正是信封加密的標準設計，也能避免額外維護一張 DEK 對照表造成資料孤兒。

* **Q2：輪換 KEK（`v1 -> v2`）之後，以前用舊 DEK 加密的歷史資料還能解開嗎？**  
  **可以。** 每筆信封標頭都記有當初包裹 DEK 的 `keyVersion`（例如 `1`）；解密時 KMS 會自動以 KEK `v1` 解開舊密文 DEK。只有當你確認舊資料都處理完畢、手動調高 `minDecryptionVersion` 或執行 `trim` 抹除 `v1` 後，舊資料才會被禁止解密。

* **Q3：為什麼解密的時候不把 DEK 也快取在本地加速？**  
  為了**即時執行撤銷與封存效力**。如果某把 KEK 剛剛因資安事件被軟停用或整個金庫被緊急封存（`seal`），解密端每次都向 KMS 驗證解包 DEK，就能確保封鎖令在毫秒內生效，不會被本地殘留快取繞過。

* **Q4：快取同一把 DEK 加密兩筆一模一樣的明文（例如兩個用戶填了相同地址），加密結果會一樣嗎？**  
  **不會。** 每一次本地 AES-256-GCM 加密都會由 `SecureRandom` 獨立產生全新的 96-bit 隨機 Nonce，再加上各自的業務 AAD（例如不同的 `userId`），產出的兩段密文會完全不同，攻擊者無法看出兩筆資料明文相同。
