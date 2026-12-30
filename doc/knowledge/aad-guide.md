# AAD（額外認證資料）原理、機制與實務場景知識手冊

> **文件定位**：本文件為**通用密碼學工程知識庫**，深入介紹 **AAD（Additional Authenticated Data，額外認證資料，亦稱 Associated Data 或 Encryption Context）** 的核心概念、防禦威脅、底層機制（AEAD 認證、無歧義確定性序列化、BoundAAD、HKDF 衍生）、設計紅線與 6 大實務適用場景。  
> **關聯知識**：[密碼學演算法知識手冊](./cryptographic-algorithms-guide.md) ｜ [資料加解密模式與機制手冊](./encryption-patterns-guide.md)  
> **本系統實作落點**：[AadContext.java](../../src/main/java/com/kms/module/application/shared/security/AadContext.java) ｜ [KmsEnvelopeCodec.java](../../src/main/java/com/kms/module/application/shared/security/KmsEnvelopeCodec.java) ｜ [三大加解密模式實作規格](../design/specs/encryption-modes-comparison.md)

---

## 1. 一分鐘白話看懂：什麼是 AAD？

在現代認證加密（**AEAD**，例如 AES-256-GCM、ChaCha20-Poly1305）中，**AAD（Additional Authenticated Data）** 是一段在加解密時額外傳入的上下文資料，它具備一句話就能記住的核心特性：

> **「AAD 本身不加密（明文可見），但受密碼學認證標籤鎖死——只要差 1 個位元，密文就徹底解不開。」**

### 生活化比喻：防竄改的「封蠟信封」
* **密文（Ciphertext）**＝ 鎖在信封裡的機密信紙（外人看不到內容）。
* **AAD（額外認證資料）**＝ 寫在信封封面上的「**收件人：王小明｜租戶：公司 A｜表單：薪資帳戶**」（郵差與系統不用拆信就看得到）。
* **認證標籤（Auth Tag）**＝ 同時蓋在「信封內容 ＋ 封面文字」上的防偽封蠟。

如果有人把王小明信封裡的密文偷抽出來，塞進「收件人：李大華」的信封裡冒領，拆信驗證時封面文字對不上封蠟，立刻當場失敗！

### AEAD 五大要素快速對照

| 要素 | 是否加密（保密） | 是否防竄改（認證） | 是否需要額外儲存 | 角色說明 |
| :--- | :---: | :---: | :---: | :--- |
| **明文 / 密文（Plaintext / Ciphertext）** | **✅ 是** | **✅ 是** | 存密文 | 真正需要保密的業務資料本體 |
| **隨機數（Nonce / IV）** | ❌ 否 | **✅ 是** | 隨密文儲存 | 確保相同明文每次加密結果都不同 |
| **認證標籤（Auth Tag）** | ❌ 否 | **✅ 是** | 隨密文儲存 | 驗證密文、Nonce 與 AAD 皆未被改動 |
| **AAD（額外認證資料）** | **❌ 否** | **✅ 是** | **通常不需額外存** | 綁定密文的歸屬上下文（解密時由既有主鍵／租戶／欄位名重建） |

---

## 2. 沒有 AAD 會發生什麼災難？—— 密文貼換攻擊

許多團隊以為「資料庫欄位已經用 AES-256-GCM 加密了，就萬無一失」，卻忽略了經典的 **密文貼換攻擊（Ciphertext Swapping / Confused Deputy Attack）**：

```mermaid
sequenceDiagram
    participant Atk as 攻擊者（擁有 DB 寫入權或備份竄改能力）
    participant DB as 業務資料庫 (users 表)
    participant App as 應用程式 + KMS

    Note over DB: 同一把 KMS 金鑰加密了全表資料：<br/>User A (VIP)：bank_enc = "kms:v1:AAA..."<br/>User B (攻擊者)：bank_enc = "kms:v1:BBB..."

    Atk->>DB: 1. 把 User A 的 "kms:v1:AAA..." 複製覆蓋到 User B 的欄位
    Atk->>App: 2. 以自己合法帳號 User B 登入「查詢我的銀行帳號」
    App->>DB: 讀取 User B 的 bank_enc（其實已是 A 的密文）

    alt ❌ 沒有使用 AAD
        App->>App: 呼叫 KMS 解密("kms:v1:AAA...") ➔ 驗章通過！
        App-->>Atk: 乖乖把 VIP User A 的真實銀行帳號明文印出來！
    else ✅ 綁定 AAD = {tenantId, userId, table, column}
        App->>App: 呼叫 KMS 解密("kms:v1:AAA...", AAD={userId: "B", ...})
        Note over App: 當初加密是用 userId="A" 算出 Auth Tag，<br/>現在用 userId="B" 重算 ➔ Tag 不符！
        App-->>Atk: 400 INTEGRITY_CHECK_FAILED（徹底攔截！）
    end
```

* **為什麼單靠 AES-GCM 防不住這種攻擊？**  
  因為 `"kms:v1:AAA..."` 本身確實是由同一把合法金鑰加密出的合法密文，內容一字未改！攻擊者不需要破解 AES，只要利用**「系統分不清這段密文原本屬於誰、屬於哪個欄位」**，就能借應用程式之手幫自己解密（Confused Deputy）。
* **AAD 補上的最後一塊拼圖**：將密文與其**不可變的業務座標**在數學上鎖死，讓密文「離開原本所屬的租戶、資料表、欄位或主鍵就瞬間變成廢鐵」。

---

## 3. AAD 的四大核心工程機制

### 3.1 參與 AEAD 認證標籤計算（不經加密器，直進認證器）

```mermaid
flowchart LR
    K["對稱金鑰 Key"] --> ENC["加密引擎 (AES-CTR / ChaCha20)"]
    N["Nonce"] --> ENC
    P["明文 Plaintext"] --> ENC --> C["密文 Ciphertext"]

    AAD["AAD 位元組<br/>(不加密，直接輸入認證器)"] --> AUTH["認證引擎 (GHASH / Poly1305)"]
    C --> AUTH
    K --> AUTH
    N --> AUTH
    AUTH --> TAG["128-bit Auth Tag"]
```

* **關鍵原則：解密端必須從「可信上下文」獨立重建 AAD**  
  解密時傳入的 `tenantId`、`userId` 必須取自**當前已通過身分驗證的 JWT / Session 或資料庫主鍵**，**絕不可**把 AAD 明文塞在密文裡再原封不動讀出來當解密 AAD——否則攻擊者連同假 AAD 一起複製過去，防護便完全失效！

### 3.2 確定性與無歧義序列化（Canonical & Length-Prefixed Encoding）

在工程上，呼叫端通常會傳入一組鍵值對 `Map<String, String>`（例如 `{"tenant": "t01", "table": "orders", "id": "9001"}`）作為 AAD。若直接隨意拼字串，會立刻踩中兩大陷阱：

1. **陷阱一：鍵名順序不固定（HashMap 漂移）**  
   Java / Go / Python 的雜湊表遍歷順序不保證一致；加密時序列化成 `a=1,b=2`，解密時變成 `b=2,a=1`，就會無故驗章失敗。  
   ➔ **解法**：序列化前一律依鍵名**字典序（Lexicographical Order，如 `TreeMap`）**排序。
2. **陷阱二：分隔符邊界歧義攻擊（Canonicalization Ambiguity）**  
   若用純字串直接拼接（如 `k1 + ":" + v1 + "|" + k2 + ":" + v2`），以下兩組完全不同的 AAD 會產出**一模一樣的位元組**：
   * 組合 A：`{"a": "b|c:d"}` ➔ `"a:b|c:d"`
   * 組合 B：`{"a": "b", "c": "d"}` ➔ `"a:b|c:d"`  
   ➔ **解法**：改採**長度前綴二進位編碼（Length-Prefixed Binary Encoding）**：
   ```text
   [4B len(keyRef)] || utf8(keyRef)
   || [4B entryCount]
   || [4B len(k1)] || utf8(k1) || [4B len(v1)] || utf8(v1)
   || [4B len(k2)] || utf8(k2) || [4B len(v2)] || utf8(v2) ...
   ```
   因為每個欄位前都明確標示位元組長度，在數學上構成**單射（Injective）映射**，徹底消除任何邊界碰撞可能。

### 3.3 BoundAAD（將信封／串流二進位標頭一併鎖死）

在**信封加密**與**大檔案串流加密**中，密文開頭帶有明文標頭（包含 `providerId`、`keyRef`、`keyVersion`、`chunkSizeBytes`、`encryptedDek`）。為了防止攻擊者竄改標頭欄位（例如偽造 `keyVersion` 或 `providerId`），進階架構會建構 **BoundAAD**：

$$\text{BoundAAD} = \operatorname{LP}(\text{headerBytes}) \;\parallel\; \operatorname{LP}(\text{CanonicalAAD}(\text{keyRef}, \text{userAad}))$$

* 其中 $\operatorname{LP}(x)$ 表示 `4-byte Big-Endian 長度前綴 || x`。
* 如此一來，**外層標頭**與**業務上下文**兩者同時受內層 AEAD Tag 保護，動任 1 bit 皆立即驗章失敗。

### 3.4 在串流加密（HKDF / OAE2）中的進階角色

在 Google Tink `AesGcmHkdfStreaming` 等串流 AEAD 協定中，AAD（或 BoundAAD）會直接作為 **HKDF-Expand 的 `info` 參數**參與衍生單檔加密子金鑰：

$$\text{DerivedKey} = \operatorname{HKDF-Expand}(\text{PRK}, \;\text{BoundAAD} \parallel \text{counter})$$

這代表只要解密時傳入的 AAD 差了 1 個字元，不只認證標籤會失敗，連衍生出的每塊加密子金鑰都會完全不同，實現全檔案層級的強上下文綁定。

---

## 4. AAD 欄位設計紅線：什麼該放？什麼絕對不能放？

| 類別 | 欄位範例 | 建議 | 理由說明 |
| :--- | :--- | :---: | :--- |
| **租戶識別** | `tenantId`（如 `corp-a`） | **✅ 必放** | SaaS 多租戶系統隔離跨租戶密文重放的核心防線 |
| **不可變主鍵 / 歸屬 ID** | `userId`、`orderId`、`recordUuid` | **✅ 推薦** | 防止同資料表不同使用者之間互相貼換密文 |
| **資料表與欄位名** | `table=users`, `column=bank_acct` | **✅ 推薦** | 防止把同一個人「地址欄位」的密文貼到「銀行帳號欄位」 |
| **邏輯金鑰與標頭** | `keyRef`、`headerBytes`（BoundAAD） | **✅ 系統自動帶入** | 防止密文跨金鑰誤解或標頭遭降級竄改 |
| **會變動的業務欄位** | `email`、`phone`、`userName`、`status`、`updatedAt` | **❌ 嚴禁放入** | 一旦使用者改信箱或更新狀態，解密端再也組不出當初的 AAD，導致**歷史資料永久無法解密**！ |
| **機密資料本身** | 密碼、身分證字號、卡號明文 | **❌ 嚴禁放入** | AAD **不加密**，可能暴露於請求欄位、快取鍵或除錯上下文 |
| **無法重現的隨機值** | `requestId`、`System.currentTimeMillis()` | **❌ 嚴禁放入** | 解密時必須提供與加密時 100% 相同的 AAD，無法重現即永久鎖死 |

---

## 5. 六大經典實務適用場景

| 編號 | 應用場景 | 建議 AAD 組成範例 | 解決的安全威脅 |
| :-: | :--- | :--- | :--- |
| **1** | **資料庫個資欄位加密** | `table=customers`, `column=id_number`, `customerId=C10086` | 防止同表跨用戶貼換、跨欄位（如電話貼到身分證）替換 |
| **2** | **SaaS 多租戶隔離** | 由系統層強制隱式注入 `__kms_tenant=corp-a`（再合併業務 AAD） | 即使租戶 A 與租戶 B 共用底層環境或同名金鑰，也絕對無法互加密／互解對方的密文 |
| **3** | **信封與大檔案串流標頭保護** | `BoundAAD = headerBytes + keyRef + {tenantId, fileId}` | 防止攻擊者竄改加密檔標頭的 `keyVersion`、`chunkSize` 或 `providerId` |
| **4** | **網路傳輸協定封包（TLS 1.3 / QUIC / WireGuard）** | 封包標頭（協定版本、封包類型、序號、來源／目的位址） | 路由器與防火牆須讀得懂明文標頭才能轉發封包，同時又能防止中間人偷改標頭導向或重放 |
| **5** | **加密 Cookie / 無狀態 Token（JWE / PASETO）** | Token Header（演算法、發行者 `iss`、受眾 `aud`、用途） | 防止攻擊者竄改未加密的 Header 執行演算法降級（Algorithm Downgrade）或跨服務重放 |
| **6** | **物件儲存加密檔（S3 / GCS / MinIO）** | `bucket=finance-reports`, `objectKey=2026/Q4.pdf`, `tenantId=corp-a` | 防止攻擊者把雲端儲存桶內的加密檔搬移或更名到其他目錄冒充合法檔案 |

---

## 6. 常見誤區速解（FAQ）

* **Q1：AAD 需要像密文一樣額外開一個資料表欄位存起來嗎？**  
  **不需要。** 好的 AAD 本身就應該由該筆資料「本來就存在且不可變的欄位」（例如資料表名、欄位名、主鍵 `id`、所屬 `tenant_id`）動態組裝出來。若你發現自己必須把 AAD 存進密文旁邊才能解密，通常代表你選錯了 AAD 欄位（或是落入了「從不受信任來源直接複製 AAD」的陷阱）。

* **Q2：AAD 欄位塞得愈多愈安全嗎？**  
  **不是。** AAD 的目標是「精準界定密文所屬的安全邊界」，通常 **2～4 個不可變欄位**（如 `tenantId` + `table` + `column` + `recordId`）就已足夠；塞入過多業務屬性只會大幅提高未來資料搬遷或欄位異動時「解不開舊資料」的維運風險。

* **Q3：如果不傳 AAD，AES-GCM 密文是不是就不安全了？**  
  不傳 AAD 時，AES-GCM 依然保有完整的**機密性（偷看無法還原）**與**單筆完整性（修改密文 1 bit 就會驗章失敗）**；你失去的是**「上下文歸屬防線」**——無法阻止攻擊者把整筆完好無缺的密文搬到別筆紀錄或別的欄位去騙系統解密。因此高安全業務（特別是資料庫加密與 SaaS 多租戶）強烈建議一律綁定 AAD。
