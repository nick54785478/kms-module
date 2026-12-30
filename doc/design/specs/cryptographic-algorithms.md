# KMS Module 加密演算法選型與實作規格書（Cryptographic Algorithms Specification）

> **文件定位**：本文件為 `kms-module` 的**系統實作規格與治理白名單**，記錄本專案鎖定的密碼學參數、01～08 模組與 API／原始碼落點、安全護欄設計決策，以及明確禁止的演算法黑名單。  
> **演算法原理解析**：關於各演算法的數學直覺、內部運作流程、優缺點比較與通用密碼學地雷，請參閱獨立知識庫 **[cryptographic-algorithms-guide.md](../../knowledge/cryptographic-algorithms-guide.md)**。  
> **白名單原始碼**：[KeyAlgorithm.java](../../../src/main/java/com/kms/module/application/shared/security/KeyAlgorithm.java) ｜ [KeyPurpose.java](../../../src/main/java/com/kms/module/application/shared/security/KeyPurpose.java)

---

## 1. 全系統演算法白名單與程式碼落點總表

| 類別 | `KeyAlgorithm` / 協定 | 系統鎖定參數規格 | 對應模組 | 實作原始碼與底層引擎對應 | 原理參考 |
| :--- | :--- | :--- | :---: | :--- | :---: |
| **保險箱秘密分享** | Shamir's Secret Sharing (SSS) | `K-of-N` 門檻分片、256-bit Root Key | **01** | OpenBao `/v1/sys/*`、[InMemoryBarrierStore.java](../../../src/main/java/com/kms/module/infrastructure/memory/InMemoryBarrierStore.java) | [知識庫 §6.1](../../knowledge/cryptographic-algorithms-guide.md#61-shamirs-secret-sharingsss-門檻秘密分享) |
| **BYOK 混合包裹** | RFC 5649 `AESWrapPad` ＋ `RSA-OAEP-SHA256` | 256-bit 一次性 Ephemeral AES Key ＋ OpenBao RSA-4096 Wrapping Public Key | **02** | [SpringVaultOpenBaoTransitKeyClient.java](../../../src/main/java/com/kms/module/infrastructure/openbao/client/impl/SpringVaultOpenBaoTransitKeyClient.java) | [知識庫 §4](../../knowledge/cryptographic-algorithms-guide.md#4-金鑰包裹key-wrappingrfc-5649-aes-kwp) |
| **對稱 AEAD（主力）** | `AES_256_GCM` | 256-bit Key、96-bit 隨機 Nonce、128-bit Tag、確定性 AAD | **02, 03, 04, 07** | OpenBao `aes256-gcm96`、[JcaAndTinkLocalAeadEngine.java](../../../src/main/java/com/kms/module/infrastructure/crypto/JcaAndTinkLocalAeadEngine.java)、[InMemoryKeyStore.java](../../../src/main/java/com/kms/module/infrastructure/memory/InMemoryKeyStore.java) | [知識庫 §2.1](../../knowledge/cryptographic-algorithms-guide.md#21-aes-256-gcmnist-sp-800-38d) |
| **對稱 AEAD（備選）** | `CHACHA20_POLY1305` | 256-bit Key、96-bit 隨機 Nonce、128-bit Tag、確定性 AAD | **02, 03, 07** | OpenBao `chacha20-poly1305`、[InMemoryKeyStore.java](../../../src/main/java/com/kms/module/infrastructure/memory/InMemoryKeyStore.java) | [知識庫 §2.2](../../knowledge/cryptographic-algorithms-guide.md#22-chacha20-poly1305rfc-8439) |
| **大檔串流 AEAD** | Google Tink `AesGcmHkdfStreaming` | 256-bit 一次性 DEK（不進快取）、HKDF-HMAC-SHA256、預設 `64 KiB` 分塊 | **04** | [JcaAndTinkLocalAeadEngine.java](../../../src/main/java/com/kms/module/infrastructure/crypto/JcaAndTinkLocalAeadEngine.java) | [知識庫 §2.3](../../knowledge/cryptographic-algorithms-guide.md#23-hkdf--大檔案串流-aeadgoogle-tink-aesgcmhkdfstreaming) |
| **非對稱簽章（首選）** | `ED25519` | Curve25519、32B 公鑰正規化為 44B X.509 SPKI（RFC 8410）、64B 簽章 | **02, 05** | OpenBao `ed25519`、[JcaLocalSignatureVerifier.java](../../../src/main/java/com/kms/module/infrastructure/crypto/JcaLocalSignatureVerifier.java)、[PublicKeyFormatNormalizer.java](../../../src/main/java/com/kms/module/infrastructure/crypto/PublicKeyFormatNormalizer.java) | [知識庫 §3.1](../../knowledge/cryptographic-algorithms-guide.md#31-ed25519rfc-8032--rfc-8410) |
| **非對稱簽章（合規）** | `EC_P256_SHA256` | NIST `secp256r1`、支援原始訊息（`SHA256withECDSA`）與 32B 預雜湊（`NONEwithECDSA`） | **02, 05** | OpenBao `ecdsa-p256`、[JcaLocalSignatureVerifier.java](../../../src/main/java/com/kms/module/infrastructure/crypto/JcaLocalSignatureVerifier.java) | [知識庫 §3.2](../../knowledge/cryptographic-algorithms-guide.md#32-ecdsa-p-256--sha-256nist-fips-186-5) |
| **非對稱簽章（RSA）** | `RSA_PSS_2048_SHA256` | 2048-bit、`RSASSA-PSS`、`MGF1-SHA256`、`saltLength=32`、`trailerField=1` | **02, 05** | OpenBao `rsa-2048`（`pss`）、[JcaLocalSignatureVerifier.java](../../../src/main/java/com/kms/module/infrastructure/crypto/JcaLocalSignatureVerifier.java) | [知識庫 §3.3](../../knowledge/cryptographic-algorithms-guide.md#33-rsa-2048-pss--sha-256rfc-8017-rsassa-pss) |
| **非對稱私鑰解密** | `RSA_OAEP_2048_SHA256` | 2048-bit、`OAEPWithSHA-256AndMGF1Padding`、顯式 `MGF1ParameterSpec.SHA256` | **02, 05** | OpenBao `rsa-2048`（`oaep`）、[InMemoryKeyStore.java](../../../src/main/java/com/kms/module/infrastructure/memory/InMemoryKeyStore.java) | [知識庫 §3.4](../../knowledge/cryptographic-algorithms-guide.md#34-rsa-2048-oaep--sha-256rfc-8017-rsaes-oaep) |
| **訊息驗證碼（MAC）** | `HMAC_SHA256` / `HMAC_SHA512` | 32B / 64B 金鑰、驗證強制 `MessageDigest.isEqual` 常數時間比對 | **02, 06** | OpenBao `/transit/hmac`、[InMemoryKeyStore.java](../../../src/main/java/com/kms/module/infrastructure/memory/InMemoryKeyStore.java) | [知識庫 §5.2](../../knowledge/cryptographic-algorithms-guide.md#52-hmac-sha256--hmac-sha512rfc-2104) |
| **密碼學安全亂數** | CSPRNG / HSM TRNG | 單次請求限制 `8 ～ 1024 bytes`、以 `SecretBytes` 封裝防日誌外洩 | **01, 02, 04, 06** | OpenBao `/sys/tools/random`、JDK `SecureRandom` | [知識庫 §6.2](../../knowledge/cryptographic-algorithms-guide.md#62-csprng密碼學安全偽隨機數產生器) |
| **防竄改稽核雜湊鏈** | `SHA-256` ＋ Canonical JSON | Jackson 3 字母排序 JSON、`prevHash \|\| "\|" \|\| canonicalJson`、創世 64 個 `0` | **08**（及 01 分片雜湊） | [CanonicalAuditJsonSerializer.java](../../../src/main/java/com/kms/module/infrastructure/audit/CanonicalAuditJsonSerializer.java)、[JpaAuditTrailRepositoryAdapter.java](../../../src/main/java/com/kms/module/infrastructure/adapter/audit/JpaAuditTrailRepositoryAdapter.java) | [知識庫 §5.1](../../knowledge/cryptographic-algorithms-guide.md#51-sha-256--sha-512fips-180-4-sha-2-家族) |

---

## 2. 系統密碼學分層架構圖

```mermaid
flowchart TB
    subgraph L1["模組 01：金庫根鑰層 (Vault & Seal)"]
        SSS["Shamir's Secret Sharing (K-of-N)<br/>分片解封還原 Root Key · 封存即記憶體清零"]
    end

    subgraph L2["模組 02：業務金鑰管理層 (Key Lifecycle & BYOK)"]
        BYOK["BYOK 匯入包裹<br/>OpenBao RSA-4096 OAEP + RFC 5649 AES-KWP"]
        KEK["KeyAlgorithm 白名單 × KeyPurpose 單一用途隔離"]
    end

    subgraph L3["模組 03～07：密碼學運算與跨後端路由層"]
        SYM["模組 03 / 07 對稱加解密與 Rewrap<br/>AES_256_GCM · CHACHA20_POLY1305<br/>kms:v1 封裝 + 確定性 AAD"]
        ENV["模組 04 信封與大檔串流<br/>本地 AES-256-GCM (BoundAAD + DEK 三維快取)<br/>Google Tink AesGcmHkdfStreaming (64 KiB)"]
        ASYM["模組 05 非對稱簽章與解密<br/>Ed25519 · EC_P256 · RSA_PSS · RSA_OAEP<br/>私鑰留金庫 + 本地 Caffeine 公鑰驗章"]
        MAC["模組 06 驗證碼與安全亂數<br/>HMAC_SHA256 / 512 (常數時間)<br/>CSPRNG (8~1024 B)"]
    end

    subgraph L4["模組 08：防竄改稽核層"]
        CHAIN["Canonical JSON + SHA-256 雜湊鏈<br/>MySQL kms_audit_log / JSONL + Spring Event EDA"]
    end

    L1 -->|"保護底層儲存金鑰"| L2
    L2 --> SYM & ENV & ASYM & MAC
    L1 & L2 & SYM & ENV & ASYM & MAC -->|"同步上鏈 (涵蓋本地快取命中)"| CHAIN
```

---

## 3. 各模組實作決策與鎖定參數規格

> 本節僅記錄 **`kms-module` 專屬的工程設計決策、參數鎖定與安全護欄**；各演算法基礎原理不重複贅述，請直接點擊各小節之知識庫連結。

### 3.1 模組 01：保險箱解封與封存（Shamir 門檻分片）
* **底層對接**：對接 OpenBao `/v1/sys/init`、`/v1/sys/unseal`、`/v1/sys/seal` 與 Rekey 流程；記憶體引擎由 [InMemoryBarrierStore.java](../../../src/main/java/com/kms/module/infrastructure/memory/InMemoryBarrierStore.java) 模擬 `K-of-N` 分片驗證與 Root Key 還原。
* **強制清零護欄**：呼叫 `POST /api/v1/kms/barrier/seal` 時，除封存底層引擎外，[BarrierCommandService.java](../../../src/main/java/com/kms/module/application/service/barrier/BarrierCommandService.java) 會同步透過 `CacheCleanerPort.invalidateAll()` 強制驅逐並清零本地所有 DEK 與公鑰快取。
* **原理參考**：[Shamir's Secret Sharing](../../knowledge/cryptographic-algorithms-guide.md#61-shamirs-secret-sharingsss-門檻秘密分享)

### 3.2 模組 02：BYOK 匯入包裹（OpenBao RSA-4096 ＋ RFC 5649 AES-KWP）
* **端點與實作**：`POST /api/v1/kms/keys/import`，由 [SpringVaultOpenBaoTransitKeyClient.java](../../../src/main/java/com/kms/module/infrastructure/openbao/client/impl/SpringVaultOpenBaoTransitKeyClient.java) 執行：
  1. 向 OpenBao `/v1/transit/wrapping_key` 取得專屬 RSA-4096 公鑰。
  2. 本地以 `SecureRandom` 生成 256-bit Ephemeral AES Key，先以 JDK `AESWrapPad` 包裹目標金鑰（對稱材料或 PKCS#8 私鑰），再以 `OAEPWithSHA-256AndMGF1Padding`（顯式 `MGF1ParameterSpec.SHA256`）包裹該暫時金鑰。
  3. 拼接 `wrappedEphemeralKey || wrappedTargetKey` 上傳 OpenBao，並於 `finally` 強制呼叫 `SecretBytes.zeroize()` 清零原始材料與暫時金鑰。
* **用途隔離強制檢核**：`KeyAlgorithm` 與 `KeyPurpose` 為一對一強制綁定，請求規格不符即拋出 `400 PURPOSE_MISMATCH`。
* **原理參考**：[RFC 5649 AES-KWP 金鑰包裹](../../knowledge/cryptographic-algorithms-guide.md#4-金鑰包裹key-wrappingrfc-5649-aes-kwp)

### 3.3 模組 03 & 07：直接對稱加密、Rewrap 與跨後端遷移（`AES_256_GCM` / `CHACHA20_POLY1305`）
* **消除廠商鎖定封裝**：對外統一回傳自描述密文 `kms:v1:<Base64Url>`（封裝 `mode`、`providerId`、`keyRef`、`keyVersion` 與底層密文負載），對外絕不洩漏 `vault:v1:` 格式；模組 07 據此執行「雙讀單寫」跨引擎路由與無明文遷移（`0x01` 對稱模式 / `0x02` 信封模式）。
* **強制確定性 AAD**：將業務上下文 Map 依鍵名排序並綁定 `canonicalKeyPath`；解密或 `rewrap` 遇 1 bit 竄改立即將 `AEADBadTagException` 轉譯為 `400 INTEGRITY_CHECK_FAILED`。
* **原理參考**：[AES-256-GCM](../../knowledge/cryptographic-algorithms-guide.md#21-aes-256-gcmnist-sp-800-38d) ｜ [ChaCha20-Poly1305](../../knowledge/cryptographic-algorithms-guide.md#22-chacha20-poly1305rfc-8439)

### 3.4 模組 04：信封加密與大檔串流（本地 `AES-256-GCM` ＋ Google Tink `AesGcmHkdfStreaming`）
* **一般信封加密（`/envelope/seal` & `/open`）**：
  * **BoundAAD 綁定**：本地 `AES/GCM/NoPadding`（12B Nonce + 16B Tag）將「完整信封標頭＋`canonicalKeyPath`＋業務 AAD」組合成 `BoundAAD`，防止攻擊者竄改封包內 `providerId` 或 `keyVersion`。
  * **DEK 三維安全快取上限**（`kms.envelope.dek-cache.*`）：單把快取 DEK 預設限制 **TTL 5 分鐘 / 最多 1,000 筆 / 最多 64 MiB**，任一維度觸頂即自動輪換並透過 Caffeine `RemovalListener` 記憶體清零。
* **大檔分塊串流加密（`/envelope/stream/seal` & `/open`）**：
  * 採用 Google Tink `AesGcmHkdfStreaming`（預設 **64 KiB** 分塊、HKDF-HMAC-SHA256）。
  * **每檔強制一次性 DEK（絕不寫入 DEK 快取）**，串流結束後於 `finally` 立即清零。
* **原理參考**：[HKDF ＋ Google Tink 串流 AEAD](../../knowledge/cryptographic-algorithms-guide.md#23-hkdf--大檔案串流-aeadgoogle-tink-aesgcmhkdfstreaming)

### 3.5 模組 05：非對稱簽章、公鑰快取驗章與私鑰解密
* **跨平台格式正規化**：
  * **Ed25519**：[PublicKeyFormatNormalizer.java](../../../src/main/java/com/kms/module/infrastructure/crypto/PublicKeyFormatNormalizer.java) 自動為 OpenBao 回傳的 32-byte 原始公鑰補上 RFC 8410 固定 12-byte ASN.1 前綴（OID `1.3.101.112`），統一輸出標準 44-byte X.509 SPKI PEM/DER。
  * **RSA-PSS**：明確鎖定 `MGF1-SHA256`、`saltLength = 32`、`trailerField = 1`，確保與 OpenBao `salt_length=hash` 100% 互通。
  * **RSA-OAEP**：明確傳入 `OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)`，規避 JDK 預設退回 MGF1-SHA1 的跨平台不相容問題。
  * **ECDSA P-256**：支援 `prehashed = true`（接收 32-byte SHA-256 摘要走 `NONEwithECDSA`）。
* **私鑰不離金庫 ＋ 本地公鑰驗章**：簽章（`/asymmetric/sign`）與解密（`/asymmetric/decrypt`）一律送底層引擎；驗章（`/asymmetric/verify`）透過本地 Caffeine 公鑰快取由 [JcaLocalSignatureVerifier.java](../../../src/main/java/com/kms/module/infrastructure/crypto/JcaLocalSignatureVerifier.java) 執行，並同步於模組 08 記為 `cacheHit = true`。
* **原理參考**：[非對稱數位簽章與解密（Ed25519 / ECDSA / RSA-PSS / RSA-OAEP）](../../knowledge/cryptographic-algorithms-guide.md#3-非對稱數位簽章與解密)

### 3.6 模組 06：HMAC 驗簽、盲索引與高熵隨機數
* **端點與護欄**：`POST /mac/sign`、`POST /mac/verify`（強制 `MessageDigest.isEqual`）、`POST /random/bytes`。
* **隨機數保護邊界**：嚴格校驗請求長度介於 **`8 ～ 1024 bytes`**（防止熵池與記憶體耗盡），並於傳輸轉換期間封裝於 `SecretBytes` 且絕不印入稽核日誌。
* **原理參考**：[HMAC-SHA256 / 512](../../knowledge/cryptographic-algorithms-guide.md#52-hmac-sha256--hmac-sha512rfc-2104) ｜ [CSPRNG](../../knowledge/cryptographic-algorithms-guide.md#62-csprng密碼學安全偽隨機數產生器)

### 3.7 模組 08：防竄改稽核雜湊鏈（MySQL `kms_audit_log` ＋ JSONL ＋ EDA）
* **確定性雜湊公式**：[CanonicalAuditJsonSerializer.java](../../../src/main/java/com/kms/module/infrastructure/audit/CanonicalAuditJsonSerializer.java) 啟用 Jackson 3 `SORT_PROPERTIES_ALPHABETICALLY`，以 `hex(SHA-256(prevHash + "|" + canonicalEventJson))` 計算（創世紀錄 `prevHash` 為 64 個 `0`）。
* **持久化與 EDA 分層**：同步寫入 [AuditLogEntity.java](../../../src/main/java/com/kms/module/infrastructure/persistence/audit/entity/AuditLogEntity.java)（全部 14 欄 `updatable = false`）或 JSONL 檔以守住序號連續性與 `Fail-Closed`；上鏈成功後才由 `AuditCommandService` 透過 Spring Event 發布至 `KMS_AUDIT` SLF4J 與外部訂閱者（詳見 [audit-eda-design.md](./audit-eda-design.md) 與 [persistence-entity-design.md](./persistence-entity-design.md)）。
* **原理參考**：[SHA-256 防竄改雜湊鏈](../../knowledge/cryptographic-algorithms-guide.md#51-sha-256--sha-512fips-180-4-sha-2-家族)

---

## 4. 系統明確禁止之演算法黑名單（Governance Blacklist）

本系統透過 [KeyAlgorithm.java](../../../src/main/java/com/kms/module/application/shared/security/KeyAlgorithm.java) 採**嚴格白名單機制**，任何未列於白名單之演算法一律於應用層邊界拒絕（`400 INVALID_ARGUMENT` / `PURPOSE_MISMATCH`）：

| 禁止演算法／做法 | 對應錯誤／防線 | 本系統強制替代方案 |
| :--- | :--- | :--- |
| **DES / 3DES / RC4** | 未列入 `KeyAlgorithm` 白名單 | `AES_256_GCM` / `CHACHA20_POLY1305` |
| **AES-ECB / AES-CBC（無認證）** | 未列入白名單，全系統僅開放 AEAD | `AES_256_GCM`（含確定性 AAD） |
| **RSA PKCS#1 v1.5（簽章／加密）** | 未列入白名單 | `RSA_PSS_2048_SHA256`、`RSA_OAEP_2048_SHA256` |
| **RSA-1024** | 模數長度未達最低門檻（2048-bit） | `RSA-2048`（BYOK 包裹採 OpenBao `RSA-4096`） |
| **MD5 / SHA-1（含 MGF1-SHA1）** | 程式碼與白名單全面停用 | `SHA-256` / `SHA-512`（顯式鎖定 `MGF1-SHA256`） |
| **固定 Nonce / `java.util.Random`** | 內部強制 `SecureRandom` ＋ DEK 三維上限 | 每次加密 96-bit CSPRNG Nonce |
| **同鑰混用（簽章兼加密／加解密兼 MAC）** | `KeyPurpose` 單一用途檢核（`400 PURPOSE_MISMATCH`） | 依業務用途各自建立獨立邏輯金鑰 |

---

## 5. 開發者快速選型查表（業務場景 ➔ API 端點）

| 你的業務場景 | 推薦 `KeyAlgorithm` | 呼叫模組與端點 |
| :--- | :--- | :--- |
| 加密少量設定密碼、API Token（`<= 64 KiB`） | `AES_256_GCM`（無 AES-NI 可選 `CHACHA20_POLY1305`） | **03**：`POST /api/v1/kms/crypto/encrypt` |
| 高併發加密個資、訂單、JSON（數千 TPS） | `AES_256_GCM`（信封加密＋DEK 三維快取） | **04**：`POST /api/v1/kms/envelope/seal` |
| 加密大檔案（PDF、報表、備份檔、影音） | `AES_256_GCM` ＋ Tink `AesGcmHkdfStreaming` | **04**：`POST /api/v1/kms/envelope/stream/seal` |
| 簽發 JWT / OIDC Token / Webhook（現代首選） | `ED25519` | **05**：`POST /api/v1/kms/asymmetric/sign` |
| 金融／政企合規簽章或大檔預雜湊簽章 | `EC_P256_SHA256`（或 `RSA_PSS_2048_SHA256`） | **05**：`POST /api/v1/kms/asymmetric/sign` |
| 外部系統以公鑰加密敏感憑證後回傳解密 | `RSA_OAEP_2048_SHA256` | **05**：`POST /api/v1/kms/asymmetric/decrypt` |
| 資料庫加密欄位搜尋（盲索引）或內部驗簽 | `HMAC_SHA256`（或高強度 `HMAC_SHA512`） | **06**：`POST /api/v1/kms/mac/sign` |
| 產生 Session ID、CSRF Token、一次性 Salt | CSPRNG（建議 `32` bytes） | **06**：`POST /api/v1/kms/random/bytes` |
