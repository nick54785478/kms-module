# 文字加密、信封加密與檔案串流加密 — 本系統實作規格與選型對照

> **文件定位**：本文件為 `kms-module` 三大資料加解密模式——**文字／小型資料直接對稱加密（模組 03）**、**高併發信封加密（模組 04）**與**大檔案串流分塊加密（模組 04）**——的**系統實作規格、二進位封裝格式、時序鏈路與 API 選型查表**。  
> **通用原理與機制知識**：關於三種模式的設計動機、Rewrap、KEK/DEK、DEK 三維配額由來、BoundAAD、OAE2 防切塊攻擊、魔數防 DoS 與記憶體清零等通用知識，請參閱 **[encryption-patterns-guide.md](../../knowledge/encryption-patterns-guide.md)**。  
> **關聯文件**：[03-symmetric-encryption.md](../modules/03-symmetric-encryption.md) ｜ [04-envelope-and-stream-encryption.md](../modules/04-envelope-and-stream-encryption.md) ｜ [cryptographic-algorithms.md](./cryptographic-algorithms.md)

---

## 1. 選型決策樹與系統對照表

### 1.1 `kms-module` API 選型決策樹

```mermaid
flowchart TD
    Start["呼叫端需加密資料或檔案"] --> Q1{"是否為檔案串流<br/>或大於數 MB？"}
    Q1 -- "是（報表 / PDF / 影像 / 備份）" --> M3["模式三：大檔案串流分塊加密<br/>POST /api/v1/kms/envelope/stream/seal<br/>(KMSS 檔頭 + 一次性 DEK + Tink 64 KiB 分塊)"]
    Q1 -- "否（文字 / JSON / 個資欄位 / Token）" --> Q2{"是否高併發（高 TPS）<br/>或單筆 > 64 KiB？"}
    Q2 -- "是（會員個資 / 訂單 / 高頻交易）" --> M2["模式二：單筆高速信封加密<br/>POST /api/v1/kms/envelope/seal<br/>(kms:v1 模式 0x02 + 本地 DEK 三維快取)"]
    Q2 -- "否（API Secret / 設定值 <= 64 KiB）" --> M1["模式一：直接對稱加密<br/>POST /api/v1/kms/crypto/encrypt<br/>(kms:v1 模式 0x01 + 原生無明文 Rewrap)"]
```

### 1.2 本系統三大模式規格總表

| 比較維度 | 模式一：文字／小型資料<br>（直接對稱加密） | 模式二：信封加密<br>（單筆高速信封） | 模式三：檔案加密<br>（大檔案串流分塊） |
| :--- | :--- | :--- | :--- |
| **所屬模組** | **模組 03** | **模組 04** | **模組 04** |
| **REST API 端點** | `POST /api/v1/kms/crypto/encrypt`<br>`POST /api/v1/kms/crypto/decrypt`<br>`POST /api/v1/kms/crypto/rewrap` | `POST /api/v1/kms/envelope/seal`<br>`POST /api/v1/kms/envelope/open` | `POST /api/v1/kms/envelope/stream/seal`<br>`POST /api/v1/kms/envelope/stream/open` |
| **Content-Type** | `application/json`（明文採 Base64） | `application/json`（明文採 Base64） | `multipart/form-data`（下載 `application/octet-stream`） |
| **鎖定負載規格** | **`<= 64 KiB`**（密文上限 `256 KiB`） | `0 B ～ 數 MB`（單筆超過快取 `maxBytes` 不回填快取） | 無上限（分塊預設 `64 KiB`，最低 `4096 B`） |
| **DEK 快取設定** | 無 DEK | 預設 **TTL 5m / 1,000 筆 / 64 MiB**（解密不快取） | **強制停用快取**（每檔專屬一次性 DEK） |
| **輸出封裝格式** | `kms:v1:<Base64Url>`（模式位元組 **`0x01`**） | `kms:v1:<Base64Url>`（模式位元組 **`0x02`**） | 二進位檔（魔數 **`KMSS`** ＋ 版本 **`0x01`**） |
| **AAD 認證範圍** | `canonicalKeyPath` ＋ 業務 `AadContext` | **BoundAAD**（完整信封標頭＋路徑＋業務 AAD） | **BoundAAD**（完整串流標頭＋路徑＋業務 AAD） |
| **無明文換鑰** | **✅ 原生支援**（OpenBao `/rewrap`） | 透過重封或模組 07 `/routing/migrate` | 透過串流重封處理 |
| **核心編解碼類別** | [KmsCiphertextEnvelope.java](../../../src/main/java/com/kms/module/application/shared/security/KmsCiphertextEnvelope.java) | [KmsEnvelopeCodec.java](../../../src/main/java/com/kms/module/application/shared/security/KmsEnvelopeCodec.java) | [KmsEnvelopeCodec.java](../../../src/main/java/com/kms/module/application/shared/security/KmsEnvelopeCodec.java) |
| **原理與機制參考** | [知識庫 §2](../../knowledge/encryption-patterns-guide.md#2-模式一直接對稱加密direct-symmetric-encryption) | [知識庫 §3](../../knowledge/encryption-patterns-guide.md#3-模式二信封加密envelope-encryption) | [知識庫 §4](../../knowledge/encryption-patterns-guide.md#4-模式三大檔案串流分塊加密chunked-streaming-encryption) |

---

## 2. 模式一實作規格：文字／小型資料直接對稱（模組 03）

* **應用服務**：[SymmetricCryptoCommandService.java](../../../src/main/java/com/kms/module/application/service/crypto/SymmetricCryptoCommandService.java) ｜ **控制器**：[SymmetricCryptoController.java](../../../src/main/java/com/kms/module/presentation/controller/SymmetricCryptoController.java)

```mermaid
sequenceDiagram
    participant App as 業務系統
    participant Svc as SymmetricCryptoCommandService
    participant OB as OpenBao Transit Engine

    Note over App,OB: 【加密】POST /api/v1/kms/crypto/encrypt
    App->>Svc: plaintext (<= 64 KiB) + keyRef + aad
    Note over Svc: 剝除版本號（強制用最新版）+ 序列化確定性 AAD
    Svc->>OB: POST /v1/transit/encrypt/:key
    OB-->>Svc: 底層密文 (vault:vN:...) + keyVersion
    Note over Svc: KmsCiphertextEnvelope 封裝為 kms:v1:<Base64Url> (首字節 0x01)
    Svc-->>App: encodedCiphertext

    Note over App,OB: 【解密】POST /api/v1/kms/crypto/decrypt
    App->>Svc: encodedCiphertext (kms:v1:...) + aad
    Note over Svc: 解析 providerId、keyRef、keyVersion、rawPayload
    Svc->>OB: 依 providerId 雙讀路由 ➔ POST /v1/transit/decrypt/:key
    OB-->>Svc: 明文 (SecretBytes，回應組裝後於 finally 清零)
    Svc-->>App: plaintextBase64
```

### 二進位封裝規格（`KmsCiphertextEnvelope` — 模式 `0x01`）

```text
kms:v1: + Base64UrlWithoutPadding(
    [1 byte ] FORMAT_VERSION_BYTE = 0x01          // 直接對稱模式標記
    [4 bytes] len(providerId)  + UTF-8 providerId // 例如 "openbao"
    [4 bytes] len(keyRef)      + UTF-8 keyRef     // 例如 "keys/orders-payment-kek"
    [4 bytes] keyVersion                          // Big-Endian 整數（>= 1）
    [4 bytes] len(rawPayload)  + rawPayload       // 底層引擎原始密文（最大 256 KiB）
)
```

* **原生 Rewrap 判斷規則**（`POST /api/v1/kms/crypto/rewrap`）：當「同後端、同金鑰且無 AAD（或底層支援原生 AAD Rewrap）」時直呼 OpenBao `/v1/transit/rewrap` 全程零明文出金庫；若指定跨金鑰 `targetKeyRef` 或跨後端，則於受控 `try-with-resources`（`SecretBytes`）內完成解密重加密並立即清零。

---

## 3. 模式二實作規格：單筆高速信封加密（模組 04 Envelope）

* **應用服務**：[EnvelopeCryptoCommandService.java](../../../src/main/java/com/kms/module/application/service/envelope/EnvelopeCryptoCommandService.java) ｜ **控制器**：[EnvelopeCryptoController.java](../../../src/main/java/com/kms/module/presentation/controller/EnvelopeCryptoController.java) ｜ **本地引擎**：[JcaAndTinkLocalAeadEngine.java](../../../src/main/java/com/kms/module/infrastructure/crypto/JcaAndTinkLocalAeadEngine.java)

```mermaid
sequenceDiagram
    participant App as 業務系統
    participant Svc as EnvelopeCryptoCommandService
    participant Cache as Caffeine DEK 三維快取
    participant OB as OpenBao Transit Engine
    participant JCA as 本地 JDK AES-256-GCM

    Note over App,JCA: 【信封加密】POST /api/v1/kms/envelope/seal
    App->>Svc: plaintext + keyRef + aad
    Svc->>Cache: acquireForEncrypt(keyRef, messageBytes)
    alt 快取命中 (cacheHit = true)
        Cache-->>Svc: 借出快取 DEK（明文複本 + encryptedDek）
    else 快取未命中 (cacheHit = false)
        Svc->>OB: POST /v1/transit/datakey/plaintext/:key
        OB-->>Svc: 新 256-bit DEK + encryptedDek
        Svc->>Cache: storeForEncrypt（單筆 <= maxBytes 時回填）
    end
    Note over Svc: 編碼 headerBytes ➔ buildBoundAad(headerBytes, canonicalKeyPath, aad)
    Svc->>JCA: AES/GCM/NoPadding (12B Nonce + 16B Tag)
    Note over Svc: KmsEnvelopeCodec 封裝為 kms:v1:<Base64Url> (首字節 0x02)<br/>finally 清零 DEK 與明文複本
    Svc-->>App: encodedCiphertext + dekCacheHit

    Note over App,JCA: 【信封解密】POST /api/v1/kms/envelope/open（刻意不走 DEK 快取）
    App->>Svc: encodedCiphertext + aad
    Note over Svc: parseSingleRecord ➔ 依 providerId 雙讀路由
    Svc->>OB: decryptDataKey(keyRef, keyVersion, encryptedDek)
    OB-->>Svc: 明文 DEK (SecretBytes)
    Svc->>JCA: 以重建之 BoundAAD 驗證並解密（finally 清零 DEK）
    Svc-->>App: plaintextBase64
```

### 二進位封裝規格（`KmsEnvelopeCodec` — 模式 `0x02`）

```text
kms:v1: + Base64UrlWithoutPadding(
    [1 byte ] MODE_ENVELOPE_BYTE = 0x02           // 單筆信封模式標記（與模式 0x01 隔離）
    [4 bytes] len(headerBytes)                    // 上限 MAX_HEADER_BYTES = 64 KiB
    [N bytes] headerBytes:
                len(providerId) + UTF-8 providerId
                len(keyRef)     + UTF-8 keyRef
                keyVersion (4-byte Big-Endian)
                len(encryptedDek) + encryptedDek
    [M bytes] aeadCipherPayload:
                12-byte random Nonce || AES-256-GCM Ciphertext || 16-byte Auth Tag
)
```

* **本系統組態鍵**（`application.yml`）：`kms.envelope.dek-cache.enabled=true`、`ttl=5m`、`max-messages=1000`、`max-bytes=67108864`（64 MiB）。

---

## 4. 模式三實作規格：大檔案串流分塊加密（模組 04 Stream）

* **應用服務**：`EnvelopeCryptoCommandService.wrapEncryptingStream` / `wrapDecryptingStream` ｜ **串流引擎**：Google Tink `AesGcmHkdfStreaming`

```mermaid
sequenceDiagram
    participant Client as 呼叫端 / Swagger UI
    participant Svc as EnvelopeCryptoCommandService
    participant OB as OpenBao Transit Engine
    participant Tink as Google Tink AesGcmHkdfStreaming

    Note over Client,Tink: 【檔案加密】POST /api/v1/kms/envelope/stream/seal (multipart/form-data)
    Client->>Svc: file + keyRef + chunkSizeBytes (預設 65536) + aadKey/aadValue
    Svc->>OB: 申請專屬一次性 DEK（絕不進快取）
    OB-->>Svc: 明文 DEK + encryptedDek
    Note over Svc: 寫出 KMSS 魔數 + 0x01 版本 + headerBytes 至 OutputStream
    Svc->>Tink: wrapEncryptingStream(dek, chunkSize, BoundAAD, destination)
    Note over Svc: finally 立即清零原始 DEK 容器
    Svc-->>Client: 下載二進位檔（原檔名 + .kms，預設 encrypted.kms）

    Note over Client,Tink: 【檔案解密】POST /api/v1/kms/envelope/stream/open (multipart/form-data)
    Client->>Svc: .kms 加密檔 + aadKey/aadValue
    Note over Svc: readStreamHeader 驗證 KMSS 與 0x01 ➔ 依 providerId 路由
    Svc->>OB: decryptDataKey(keyRef, keyVersion, encryptedDek)
    Svc->>Tink: wrapDecryptingStream(dek, chunkSize, BoundAAD, source)
    Tink-->>Client: 邊讀邊驗章還原下載（自動去除 .kms 或退回 decrypted.bin）
```

### 二進位檔案格式規格（`KmsEnvelopeCodec` — `KMSS` 格式）

```text
Offset 0..3  [4 bytes] STREAM_MAGIC          = 'K','M','S','S'  // 串流檔頭魔數簽章
Offset 4     [1 byte ] STREAM_HEADER_VERSION = 0x01             // 標頭格式版本號
Offset 5..8  [4 bytes] len(headerBytes)                         // 上限 MAX_HEADER_BYTES = 64 KiB
Offset 9..   [N bytes] headerBytes:
                         len(providerId)     + UTF-8 providerId
                         len(keyRef)         + UTF-8 keyRef
                         keyVersion          (4-byte Big-Endian)
                         chunkSizeBytes      (4-byte Big-Endian, >= 4096)
                         len(encryptedDek)   + encryptedDek
後續串流     [Stream ] Google Tink AesGcmHkdfStreaming 分塊密文串流
```

* **檔名清洗與還原規則**（[EnvelopeCryptoController.java](../../../src/main/java/com/kms/module/presentation/controller/EnvelopeCryptoController.java)）：`KMSS` 標頭不存原始檔名；加密下載前會移除路徑字元與控制字元並附加 `.kms`；解密上傳若檔名以 `.kms` 結尾即自動去除還原，否則安全退回 `decrypted.bin`。

---

## 5. 本系統共通防禦與錯誤碼規格

| 安全規則 | 實作細節 | 違規時回傳錯誤碼 |
| :--- | :--- | :--- |
| **模式嚴格隔離** | 拿 `0x01`（模組 03）密文呼叫 `/envelope/open`，或拿 `0x02`（模組 04）密文呼叫 `/crypto/decrypt` | `400 INTEGRITY_CHECK_FAILED` |
| **AAD 一致性檢核** | 解密時缺少或改動任一業務 AAD 鍵值對 | `400 INTEGRITY_CHECK_FAILED` |
| **標頭防 DoS 上限** | 標頭長度超過 `MAX_HEADER_BYTES`（`64 KiB`）或直接對稱密文超過 `256 KiB` | `400 INTEGRITY_CHECK_FAILED` |
| **跨後端雙讀路由** | 標頭 `providerId` 對應的引擎未註冊 | `404 PROVIDER_NOT_FOUND` |
| **敏感記憶體清零** | 明文與 DEK 皆以 [SecretBytes.java](../../../src/main/java/com/kms/module/application/shared/security/SecretBytes.java) 包覆並於 `finally` 歸零 | — |
| **全覆蓋防竄改稽核** | 全部操作（含本地快取命中 `cacheHit=true`）同步寫入模組 08 `kms_audit_log` 雜湊鏈 | `500 AUDIT_HOOK_FAILED`（Fail-Closed 時） |

---

## 6. 開發者實戰選型查表

| 業務場景 | 推薦模式與端點 | 備註 |
| :--- | :--- | :--- |
| 第三方金流 Secret、OAuth Client Secret、系統密鑰設定 | **模式一**：`POST /api/v1/kms/crypto/encrypt` | 享 OpenBao 原生零明文 `/rewrap` |
| 會員身分證、手機、銀行帳號（高頻 DB 欄位） | **模式二**：`POST /api/v1/kms/envelope/seal` | 命中 DEK 快取享本地微秒級加密 |
| 整筆訂單 JSON、醫療紀錄（數十 KB ～ 數 MB） | **模式二**：`POST /api/v1/kms/envelope/seal` | 超越 64 KiB 直接對稱上限且具 BoundAAD |
| 財務月報 PDF、合約掃描檔、CSV、冷備份壓縮檔 | **模式三**：`POST /api/v1/kms/envelope/stream/seal` | 常數記憶體＋每檔一次性 DEK＋防截斷 |
| 加密欄位須支援資料庫精準搜尋 | **模式二（存密文）＋模組 06 `HMAC_SHA256`（存盲索引）** | 詳見 [06-mac-and-random.md](../modules/06-mac-and-random.md) |
