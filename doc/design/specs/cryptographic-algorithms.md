# 加密演算法選型與模組對照規格書（Cryptographic Algorithms Specification）

> **文件定位**：完整盤點 `kms-module` 目前採用的所有現代密碼學演算法、核心參數配置、設計取捨理由（為什麼這樣用）、明確禁止的淘汰演算法，以及每個演算法在 **模組 01～08** 與實際程式碼中的落點。  
> **演算法白名單核心程式**：[KeyAlgorithm.java](../../../src/main/java/com/kms/module/application/shared/security/KeyAlgorithm.java)

---

## 1. 全域總覽表：演算法 × 用途 × 對應模組

| 類別 | 演算法／協定 | 關鍵參數規格 | 主要使用模組 | 底層實作位置（OpenBao / 本地 JCA・Tink） |
| :--- | :--- | :--- | :---: | :--- |
| **秘密分享與保險箱保護** | **Shamir's Secret Sharing (SSS)**＋Root Key 分層保護 | `K-of-N` 門檻分片、256-bit Root Key | **01** | OpenBao `/v1/sys/*`、[InMemoryBarrierStore.java](../../../src/main/java/com/kms/module/infrastructure/memory/InMemoryBarrierStore.java) |
| **BYOK 安全包裹** | **RFC 5649 AES-KWP** ＋ **RSA-OAEP-SHA256** | 256-bit 暫時 AES Key ＋ OpenBao RSA-4096 公鑰 | **02** | [SpringVaultOpenBaoTransitKeyClient.java](../../../src/main/java/com/kms/module/infrastructure/openbao/client/impl/SpringVaultOpenBaoTransitKeyClient.java) |
| **對稱認證加密（AEAD）** | **AES-256-GCM** | 256-bit Key、96-bit 隨機 Nonce、128-bit Tag、確定性 AAD | **02, 03, 04, 07** | OpenBao `aes256-gcm96`、[JcaAndTinkLocalAeadEngine.java](../../../src/main/java/com/kms/module/infrastructure/crypto/JcaAndTinkLocalAeadEngine.java)、[InMemoryKeyStore.java](../../../src/main/java/com/kms/module/infrastructure/memory/InMemoryKeyStore.java) |
| **對稱認證加密（AEAD）** | **ChaCha20-Poly1305** | 256-bit Key、96-bit 隨機 Nonce、128-bit Poly1305 Tag | **02, 03, 07** | OpenBao `chacha20-poly1305`、[InMemoryKeyStore.java](../../../src/main/java/com/kms/module/infrastructure/memory/InMemoryKeyStore.java) |
| **大檔案串流 AEAD** | **Google Tink `AesGcmHkdfStreaming`** | 256-bit 一次性 DEK、HKDF-HMAC-SHA256、預設 64 KiB 分塊 | **04** | [JcaAndTinkLocalAeadEngine.java](../../../src/main/java/com/kms/module/infrastructure/crypto/JcaAndTinkLocalAeadEngine.java) |
| **非對稱數位簽章** | **Ed25519**（RFC 8032 / 8410） | Curve25519、32-byte 公鑰（正規化為 44-byte X.509 SPKI）、64-byte 簽章 | **02, 05** | OpenBao `ed25519`、[JcaLocalSignatureVerifier.java](../../../src/main/java/com/kms/module/infrastructure/crypto/JcaLocalSignatureVerifier.java)、[PublicKeyFormatNormalizer.java](../../../src/main/java/com/kms/module/infrastructure/crypto/PublicKeyFormatNormalizer.java) |
| **非對稱數位簽章** | **ECDSA P-256 + SHA-256** | NIST `secp256r1`、支援原始訊息與 32-byte 預雜湊（`NONEwithECDSA`） | **02, 05** | OpenBao `ecdsa-p256`、[JcaLocalSignatureVerifier.java](../../../src/main/java/com/kms/module/infrastructure/crypto/JcaLocalSignatureVerifier.java) |
| **非對稱數位簽章** | **RSA-2048 PSS + SHA-256** | 2048-bit、`RSASSA-PSS`、MGF1-SHA256、`saltLength=32` | **02, 05** | OpenBao `rsa-2048`（`pss`）、[JcaLocalSignatureVerifier.java](../../../src/main/java/com/kms/module/infrastructure/crypto/JcaLocalSignatureVerifier.java) |
| **非對稱私鑰解密** | **RSA-2048 OAEP + SHA-256** | 2048-bit、`OAEPWithSHA-256AndMGF1Padding`、MGF1-SHA256 | **02, 05** | OpenBao `rsa-2048`（`oaep`）、[InMemoryKeyStore.java](../../../src/main/java/com/kms/module/infrastructure/memory/InMemoryKeyStore.java) |
| **訊息驗證碼（MAC）** | **HMAC-SHA256 / HMAC-SHA512** | 256-bit / 512-bit 金鑰、常數時間比對（`MessageDigest.isEqual`） | **02, 06** | OpenBao `/transit/hmac`、[InMemoryKeyStore.java](../../../src/main/java/com/kms/module/infrastructure/memory/InMemoryKeyStore.java) |
| **密碼學安全亂數** | **CSPRNG / HSM TRNG** | 單次 8 ～ 1024 bytes、受控封裝於 `SecretBytes` | **01, 02, 04, 06** | OpenBao `/sys/tools/random`、JDK `SecureRandom` |
| **防竄改稽核雜湊鏈** | **SHA-256 ＋ Canonical JSON Hash Chain** | 256-bit 摘要、字母排序 JSON、64 個 `0` 創世前序雜湊 | **08**（及 01 分片雜湊） | [CanonicalAuditJsonSerializer.java](../../../src/main/java/com/kms/module/infrastructure/audit/CanonicalAuditJsonSerializer.java)、[HashChainAuditStore.java](../../../src/main/java/com/kms/module/infrastructure/audit/HashChainAuditStore.java)、[JpaAuditTrailRepositoryAdapter.java](../../../src/main/java/com/kms/module/infrastructure/adapter/JpaAuditTrailRepositoryAdapter.java) |

---

## 2. 密碼學架構分層關係圖

```mermaid
flowchart TB
    subgraph L1["模組 01：金庫根鑰層 (Vault & Seal)"]
        SSS["Shamir's Secret Sharing (K-of-N)<br/>分片解封還原 Root Key"]
    end

    subgraph L2["模組 02：業務金鑰管理層 (Key Lifecycle & BYOK)"]
        BYOK["BYOK 匯入包裹<br/>RSA-OAEP-SHA256 + RFC 5649 AES-KWP"]
        KEK["業務金鑰白名單 (KeyAlgorithm)<br/>用途強制隔離 (KeyPurpose)"]
    end

    subgraph L3["模組 03～07：密碼學運算與跨後端路由層"]
        SYM["模組 03 / 07 直接對稱加解密<br/>AES-256-GCM · ChaCha20-Poly1305<br/>+ 確定性 AAD"]
        ENV["模組 04 信封與大檔串流<br/>本地 AES-256-GCM (BoundAAD)<br/>Google Tink AesGcmHkdfStreaming"]
        ASYM["模組 05 非對稱簽章與解密<br/>Ed25519 · ECDSA P-256 · RSA-PSS<br/>RSA-OAEP-SHA256"]
        MAC["模組 06 驗證碼與安全亂數<br/>HMAC-SHA256 / 512 (常數時間)<br/>CSPRNG"]
    end

    subgraph L4["模組 08：防竄改稽核層"]
        CHAIN["Canonical JSON + SHA-256 雜湊鏈<br/>MySQL kms_audit_log / JSONL 驗證"]
    end

    L1 -->|"保護底層儲存金鑰"| L2
    L2 --> SYM & ENV & ASYM & MAC
    L1 & L2 & SYM & ENV & ASYM & MAC -->|"每筆操作(含本地快取命中)"| CHAIN
```

---

## 3. 各演算法詳細介紹與設計考量

### 3.1 對稱認證加密（AEAD）：`AES_256_GCM` 與 `CHACHA20_POLY1305`

#### 演算法介紹
* **AES-256-GCM**（NIST SP 800-38D）：結合 256-bit AES 分組加密與 Galois/Counter Mode（GCM），單次運算同時提供**機密性（Confidentiality）**與**完整性認證（Authenticity）**。本專案固定採用 **96-bit（12 bytes）隨機 Nonce** 與 **128-bit（16 bytes）認證標籤**（二進位負載格式：`12-byte nonce || ciphertext || 16-byte tag`）。
* **ChaCha20-Poly1305**（RFC 8439）：由 Daniel J. Bernstein 設計的現代串流加密（ChaCha20）搭配一次性驗證碼（Poly1305），同樣採 256-bit 金鑰、96-bit Nonce 與 128-bit 認證標籤。

#### 為什麼要這樣使用？
1. **全面採用 AEAD（認證加密），杜絕未認證加密**：相較於傳統 AES-CBC（若未額外做 Encrypt-then-MAC，極易遭受 Padding Oracle 攻擊），AEAD 只要密文、Nonce 或 AAD 遭竄改 1 bit，解密階段立即拋出 `AEADBadTagException` 並轉為 `400 INTEGRITY_CHECK_FAILED`，不釋出任何未驗證明文。
2. **強制綁定確定性 AAD（Context Binding）**：模組 03 將業務欄位與 `canonicalKeyPath` 序列化為確定性 AAD；模組 04 更進一步將「完整信封標頭＋金鑰路徑＋業務 AAD」組合成 `BoundAAD`，徹底防範攻擊者把用戶 A 的密文貼到用戶 B 欄位、或竄改密文標頭內的 `providerId`／`keyVersion`。
3. **雙引擎互補（AES-256-GCM 為主、ChaCha20-Poly1305 為輔）**：
   * 現代伺服器 CPU（x86_64 / ARMv8）具備 **AES-NI** 與 **CLMUL** 硬體指令集，使 AES-256-GCM 在模組 04 本地信封加密可達微秒級超高吞吐，且符合 FIPS 140-3 合規要求。
   * 在缺乏 AES 硬體加速的環境（如舊型容器或邊緣節點），ChaCha20-Poly1305 純軟體實作更快且天生採 ARX（加、旋、異或）運算、免疫快取計時側信道攻擊。
4. **避免 Nonce 碰撞風險**：模組 04 的本地 DEK 快取強制套用**三維安全上限（TTL 5 分鐘 / 1,000 筆 / 64 MiB）**，在遠低於 AES-GCM 隨機 96-bit Nonce 生日界線（$2^{32}$ 次）前便自動輪換並清零舊 DEK。

#### 使用模組
* **模組 02（Key Lifecycle）**：建立與輪換對稱金鑰（KEK）。
* **模組 03（Symmetric Encryption）**：直接對稱加解密與零明文 `rewrap`。
* **模組 04（Envelope Encryption）**：使用 OpenBao/JCA 以 KEK 包裹 DEK，並在 JVM 本地以 `AES/GCM/NoPadding` 高速加密業務負載。
* **模組 07（Multi-Backend Routing）**：跨後端密文遷移（`0x01` 對稱模式與 `0x02` 信封模式）。

---

### 3.2 大檔案分塊串流認證加密：Google Tink `AesGcmHkdfStreaming`

#### 演算法介紹
* 基於 Google Tink 實作的 **ONLINE AEAD（OAE2）** 分塊串流加密協定：以輸入的 256-bit 一次性 DEK 與隨機鹽值透過 **HKDF-HMAC-SHA256**（RFC 5869）衍生單檔主密鑰，將任意大小的檔案切割成固定區段（預設 **64 KiB / 65,536 bytes**），每個區段使用「唯一遞增區段序號＋末塊旗標（last-segment byte）」構成獨立 Nonce 執行 AES-256-GCM 加密。

#### 為什麼要這樣使用？
1. **徹底解決大檔案記憶體溢位（OOM）**：傳統單次 AES-GCM 解密前必須把整個檔案緩衝進記憶體驗證尾端 Tag（500 MB 檔案直接吃爆 Heap）；分塊串流讓系統以固定數十 KB 的常數記憶體即可邊讀邊驗章解密 GB 級檔案。
2. **防範土法切塊的三大經典漏洞**：若開發者自行用迴圈逐塊做獨立 AES-GCM，攻擊者可輕易「調換第 2 塊與第 3 塊順序」、「刪除中間某塊」或「截斷檔案最後幾塊」而解密端渾然不知。`AesGcmHkdfStreaming` 透過區段索引綁定 Nonce 與末塊旗標，**任何重排、刪塊或截斷尾端 1 個位元組都會立即驗章失敗**（轉換為 `IntegrityCheckFailedException`）。
3. **每檔專屬一次性 DEK（絕不進快取）**：避免超大檔案耗盡快取配額，並讓每份檔案具備完全獨立的金鑰生命週期。

#### 使用模組
* **模組 04（Envelope & Stream Encryption）**：`POST /api/v1/kms/envelope/stream/seal` 與 `POST /api/v1/kms/envelope/stream/open`（[JcaAndTinkLocalAeadEngine.java](../../../src/main/java/com/kms/module/infrastructure/crypto/JcaAndTinkLocalAeadEngine.java)）。

---

### 3.3 非對稱數位簽章：`ED25519`、`EC_P256_SHA256`、`RSA_PSS_2048_SHA256`

#### 演算法介紹
* **Ed25519**（RFC 8032）：基於 Twisted Edwards 曲線（Curve25519）與 SHA-512 的現代橢圓曲線簽章；公鑰僅 32 bytes、簽章固定 64 bytes。
* **ECDSA P-256 + SHA-256**（NIST FIPS 186-5，`secp256r1`）：業界應用最廣的 256-bit 橢圓曲線簽章（對應 JWT `ES256`），同時支援原始訊息（`SHA256withECDSA`）與 32-byte 預雜湊摘要（`NONEwithECDSA`）。
* **RSA-2048 PSS + SHA-256**（RFC 8017 `RSASSA-PSS`）：採用機率式鹽值填充（MGF1-SHA256、`saltLength = 32`、`trailerField = 1`）的現代 RSA 簽章方案（對應 JWT `PS256`）。

#### 為什麼要這樣使用？
1. **首推 Ed25519（效能與安全性最佳）**：Ed25519 採**確定性簽章（Deterministic）**，不需要每次簽章依賴外部隨機數 $k$，從數學結構上徹底消滅 ECDSA 因亂數品質不佳或 Nonce 重用導致私鑰瞬間外洩的風險，且驗章速度極快、天然抗側信道攻擊。
   * 另透過 [PublicKeyFormatNormalizer.java](../../../src/main/java/com/kms/module/infrastructure/crypto/PublicKeyFormatNormalizer.java) 依 **RFC 8410** 自動為 OpenBao 回傳的 32-byte 原始公鑰加上固定 12-byte ASN.1 前綴（OID `1.3.101.112`），轉為標準 44-byte X.509 SPKI PEM/DER，與 OpenSSL、JDK JCA、Nimbus JOSE 100% 互通。
2. **提供 ECDSA P-256 滿足金融與跨平台合規**：部分既有系統、HSM、WebAuthn 或金融合規標準（FIPS）要求 NIST P-256，且當待簽章檔案過大時，允許客戶端先計算 SHA-256 再以 `prehashed = true` 僅傳送 32 bytes 至 KMS 簽章，節省網路頻寬。
3. **RSA 強制使用 PSS 而非舊式 PKCS#1 v1.5**：RSA PKCS#1 v1.5 歷史上存在多次簽章偽造漏洞（Bleichenbacher's `e=3` 攻擊），故白名單只開放具備嚴格安全性證明的 **RSA-PSS**，並明確鎖定 `saltLength = 32` 以確保本機 JCA 與 OpenBao（`salt_length = hash`）100% 互通。
4. **私鑰不離金庫 ＋ 本地公鑰快取驗章**：簽章一律在 OpenBao 內執行（私鑰永不匯出）；驗章則將公鑰快取於本地 Caffeine 並在 JVM 內以 [JcaLocalSignatureVerifier.java](../../../src/main/java/com/kms/module/infrastructure/crypto/JcaLocalSignatureVerifier.java) 完成微秒級驗章，避免高頻 JWT／Webhook 驗章打爆 KMS。

#### 使用模組
* **模組 02（Key Lifecycle）**：鑄造、輪換與 BYOK 匯入非對稱簽章金鑰。
* **模組 05（Asymmetric Crypto）**：`POST /asymmetric/sign`、`GET /asymmetric/public-key`、`POST /asymmetric/verify`。

---

### 3.4 非對稱私鑰解密：`RSA_OAEP_2048_SHA256`

#### 演算法介紹
* **RSA-2048 OAEP + SHA-256**（RFC 8017 `RSAES-OAEP`）：使用 SHA-256 作為主雜湊函式，並明確指定 **MGF1-SHA256** 作為遮罩生成函式（`RSA/ECB/OAEPWithSHA-256AndMGF1Padding` + `OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)`）。

#### 為什麼要這樣使用？
1. **取代易受 Padding Oracle 攻擊的 RSA PKCS#1 v1.5**：PKCS#1 v1.5 解密存在著名的 Bleichenbacher 選擇密文攻擊（百萬訊息攻擊），OAEP 透過隨機化填充與雙向遮罩達成 IND-CCA2 安全性。
2. **顯式鎖定 `MGF1-SHA256` 防範 JDK 預設陷阱**：JDK 字串 `"RSA/ECB/OAEPWithSHA-256AndMGF1Padding"` 若未傳入 `OAEPParameterSpec`，預設會把 MGF1 退回 **SHA-1**，導致與 OpenBao／OpenSSL（預設 MGF1-SHA256）解密失敗。專案程式碼明確傳入 `OAEPParameterSpec` 消除此跨平台地雷。
3. **強制用途隔離（Key Separation）**：同一把 RSA 金鑰在密碼學上絕不可混用於「簽章」與「解密」，因此 `KeyAlgorithm` 將 `RSA_PSS_2048_SHA256`（`ASYMMETRIC_SIGN`）與 `RSA_OAEP_2048_SHA256`（`ASYMMETRIC_DECRYPT`）嚴格拆分為兩個獨立演算法，混用即回傳 `400 PURPOSE_MISMATCH`。

#### 使用模組
* **模組 02（Key Lifecycle）**：建立與管理解密金鑰；另於 **BYOK 匯入流程**使用 OpenBao 的 RSA-4096 OAEP-SHA256 Wrapping Public Key 保護暫時 AES 金鑰。
* **模組 05（Asymmetric Crypto）**：`GET /asymmetric/public-key`、`POST /asymmetric/decrypt`。

---

### 3.5 BYOK 金鑰匯入混合包裹：`RFC 5649 AES-KWP` ＋ `RSA-OAEP-SHA256`

#### 演算法介紹
* **AES Key Wrap with Padding（AES-KWP，RFC 5649，JDK `AESWrapPad`）**搭配 **RSA-OAEP-SHA256**：
  1. 向 OpenBao `/v1/transit/wrapping_key` 取得專屬 RSA-4096 包裹公鑰。
  2. 本地以 `SecureRandom` 產生 256-bit 一次性暫時金鑰（Ephemeral AES Key）。
  3. 使用 **AES-KWP** 以該暫時金鑰包裹目標匯入金鑰（對稱金鑰或 PKCS#8 非對稱私鑰）。
  4. 使用 OpenBao RSA-4096 公鑰以 **RSA-OAEP-SHA256** 加密該暫時 AES 金鑰。
  5. 串接輸出 `wrappedEphemeralKey || wrappedTargetKey` 傳送給 OpenBao 匯入，並於 `finally` 立即清零本地暫時金鑰與原始材料。

#### 為什麼要這樣使用？
1. **支援任意長度金鑰材料（特別是 RSA/EC PKCS#8 私鑰）**：RSA-OAEP 單次可加密的明文長度受限於模數長度（無法直接加密數百至上千 bytes 的 RSA 私鑰）；採用混合包裹後，AES-KWP 無長度限制且自動處理非 8-byte 倍數的填充與完整性驗證。
2. **端對端傳輸防護（縱深防禦）**：即使存在內部反向代理、TLS 終止節點或除錯封包側錄，外部匯入的企業自有金鑰（BYOK）全程處於雙層加密密文狀態，唯有目標 OpenBao 實例內的對應包裹私鑰能夠解開。

#### 使用模組
* **模組 02（Key Lifecycle & BYOK）**：`POST /api/v1/kms/keys/import`（[SpringVaultOpenBaoTransitKeyClient.java](../../../src/main/java/com/kms/module/infrastructure/openbao/client/impl/SpringVaultOpenBaoTransitKeyClient.java)）。

---

### 3.6 訊息驗證碼與高熵隨機數：`HMAC_SHA256`、`HMAC_SHA512` 與 `CSPRNG`

#### 演算法介紹
* **HMAC-SHA256 / HMAC-SHA512**（RFC 2104）：基於密鑰與 SHA-2 雜湊函式建構的訊息驗證碼（輸出 32 bytes / 64 bytes），驗證端一律透過 `MessageDigest.isEqual(...)` 執行**常數時間比對（Constant-Time Comparison）**。
* **CSPRNG（密碼學安全偽隨機數產生器）**：OpenBao 端透過 `/v1/sys/tools/random`（未來接 HSM 時可切換硬體真隨機源 TRNG）；本機與記憶體引擎採用 JDK `SecureRandom`。

#### 為什麼要這樣使用？
1. **高效防竄改與可搜尋加密盲索引（Blind Index）**：HMAC 不像非對稱簽章消耗大量 CPU，極適合內部微服務／Webhook 高頻驗簽；同時因同金鑰同輸入必得相同確定性摘要，可用於資料庫敏感欄位（如手機、身分證）的**盲索引查詢**，且因具備高熵密鑰保護，徹底免疫彩虹表反查攻擊。
2. **常數時間比對防範計時側信道攻擊（Timing Attack）**：一般的 `Arrays.equals` 或字串 `equals` 在第一個不符位元組即提早返回，攻擊者可透過統計奈秒級回應時間逐位元組猜出正確 MAC；強制使用 `MessageDigest.isEqual` 消除此漏洞。
3. **防範可預測亂數與 OOM**：限制單次請求介於 `8 ～ 1024 bytes`（避免濫用耗盡熵池或記憶體），並以 `SecretBytes` 保護亂數回傳後不殘留於稽核日誌。

#### 使用模組
* **模組 06（MAC & Randomness）**：`POST /api/v1/kms/mac/sign`、`POST /api/v1/kms/mac/verify`、`POST /api/v1/kms/random/bytes`。
* **模組 01 / 02 / 04**：`SecureRandom` 亦廣泛用於生成 Root Key、解封分片、DEK 與 AEAD Nonce。

---

### 3.7 保險箱秘密分享與防竄改稽核雜湊鏈：`Shamir's Secret Sharing` 與 `SHA-256 Hash Chain`

#### 演算法介紹
* **Shamir's Secret Sharing（SSS）**：基於有限體多項式插值的 `K-of-N` 門檻秘密分享演算法，將解封金鑰拆成 $N$ 份分片，須湊足至少 $K$ 份不同分片方能還原根鑰，少於 $K$ 份在資訊理論上完全無法推敲任何位元。
* **SHA-256 防竄改雜湊鏈（Hash Chain）**：每筆稽核事件先經 Jackson 3 轉為鍵名依字母排序的確定性 **Canonical JSON**，再將前一筆雜湊值與本筆內容串接計算：
  $$\text{entryHash}_i = \text{SHA-256}(\text{prevHash}_i \parallel \text{canonicalJson}_i)$$
  其中第 1 筆創世紀錄固定以 64 個 `0` 作為 `prevHash`。

#### 為什麼要這樣使用？
1. **消除單點人為信任風險（模組 01）**：保險箱解封分片可分發給不同資安主管或值班人員保管（例如 5 份取 3 份），避免單一管理員離職遺失或監守自盜；緊急封存（`seal`）時立即將記憶體內 Root Key 與本地快取全數覆寫為 `0x00`。
2. **補齊本地快取稽核盲區與防 DBA 事後竄改（模組 08）**：信封加密（模組 04）與公鑰驗章（模組 05）命中本地快取時不會打到 OpenBao，透過應用層雜湊鏈落地至 MySQL `kms_audit_log` 或 JSONL 檔案，即使擁有資料庫 `UPDATE/DELETE` 權限的人事後偷改 1 個字元或刪除任一行，呼叫 `POST /api/v1/kms/audit/verify` 皆可當場抓包並回報首筆異常序號（`firstBrokenSequence`）。

#### 使用模組
* **模組 01（Vault & Seal）**：初始化、門檻解封、緊急封存與 Rekey 分片更換。
* **模組 08（Security Audit）**：`GET /api/v1/kms/audit/events`、`POST /api/v1/kms/audit/verify`、`GET /api/v1/kms/audit/metrics`。

---

## 4. 明確禁止使用的演算法（黑名單與防護原則）

本系統透過 [KeyAlgorithm.java](../../../src/main/java/com/kms/module/application/shared/security/KeyAlgorithm.java) 採**嚴格白名單機制**，以下演算法一律於 API 與應用層邊界直接拒絕：

| 禁止演算法／做法 | 排除原因 | 本系統替代方案 |
| :--- | :--- | :--- |
| **DES / 3DES / RC4** | 金鑰長度過短或存在嚴重密碼分析弱點（Sweet32 等），已被 NIST 全面淘汰 | `AES_256_GCM` / `CHACHA20_POLY1305` |
| **AES-ECB / AES-CBC（無認證）** | ECB 洩漏明文型態；CBC 無完整性保護且易受 Padding Oracle 攻擊 | `AES_256_GCM`（AEAD＋確定性 AAD） |
| **RSA PKCS#1 v1.5（加密／簽章）** | 存在 Bleichenbacher Padding Oracle 與簽章偽造歷史漏洞 | `RSA_OAEP_2048_SHA256`、`RSA_PSS_2048_SHA256` |
| **RSA-1024** | 模數過短，現代算力下安全強度不足 | 最低 `RSA-2048`（BYOK 包裹採 `RSA-4096`） |
| **MD5 / SHA-1** | 均已被實際碰撞攻破，不應用於數位簽章、MGF1 或稽核鏈 | `SHA-256` / `SHA-512`（並顯式鎖定 `MGF1-SHA256`） |
| **固定 Nonce / `java.util.Random`** | AEAD 重複 Nonce 會直接摧毀機密性與認證性；`Random` 具可預測性 | 每次加密獨立 96-bit `SecureRandom` Nonce＋DEK 三維上限 |
| **金鑰混用（同鑰兼簽章與加密）** | 跨協定密文／簽章交互可能造成私鑰或明文外洩 | `KeyPurpose` 強制單一用途隔離（違規回傳 `PURPOSE_MISMATCH`） |

---

## 5. 快速選型決策指南（開發者查表）

| 你的業務場景 | 建議演算法 | 呼叫模組 |
| :--- | :--- | :---: |
| 加密少量設定密碼、API Token（`<= 64 KiB`） | `AES_256_GCM`（或無 AES-NI 環境選 `CHACHA20_POLY1305`） | **03**（`/crypto/encrypt`） |
| 高併發加密用戶個資、訂單、JSON（數千 TPS） | `AES_256_GCM`（信封加密＋DEK 三維快取） | **04**（`/envelope/seal`） |
| 加密大檔案（PDF、報表、影像、備份壓縮檔） | `AES_256_GCM` ＋ Tink `AesGcmHkdfStreaming` | **04**（`/envelope/stream/seal`） |
| 簽發 JWT / OIDC Token / Webhook（現代首選） | `ED25519` | **05**（`/asymmetric/sign`） |
| 金融／政企合規簽章或大檔預雜湊簽章 | `EC_P256_SHA256`（或 `RSA_PSS_2048_SHA256`） | **05**（`/asymmetric/sign`） |
| 外部系統以公鑰加密敏感憑證後回傳後端解密 | `RSA_OAEP_2048_SHA256` | **05**（`/asymmetric/decrypt`） |
| 資料庫加密欄位搜尋（盲索引）或高速內部驗簽 | `HMAC_SHA256`（或高強度選 `HMAC_SHA512`） | **06**（`/mac/sign`） |
| 產生 Session ID、CSRF Token、一次性 Salt | CSPRNG（32 bytes） | **06**（`/random/bytes`） |
