# 密碼學演算法知識手冊（Cryptographic Algorithms Knowledge Guide）

> **文件定位**：本文件為**通用密碼學原理與工程實務知識庫**（與特定專案實作解耦），以白話說明搭配數學直覺、運作流程圖、演算法橫向比較與常見踩坑解析，說明現代密碼學核心演算法「**是什麼、如何運作、防禦什麼威脅、以及工程實作上要注意什麼**」。  
> **專案實作規格對照**：若欲查詢本系統（`kms-module`）鎖定的具體參數、01～08 模組 API 落點、`KeyAlgorithm` 白名單／黑名單與原始碼位置，請參閱 **[cryptographic-algorithms.md](../design/specs/cryptographic-algorithms.md)**。

---

## 1. 現代密碼學五大支柱總覽

企業級金鑰管理系統（KMS）通常由五大類現代密碼學基礎元件組成，各自解決不同的安全目標（**機密性 Confidentiality**、**完整性 Integrity**、**來源認證 Authenticity**、**不可否認性 Non-Repudiation** 與 **門檻分權 Threshold Trust**）：

```mermaid
flowchart LR
    Root["現代密碼學五大支柱"]

    Root --> C1["1. 對稱認證加密 (AEAD)"]
    C1 --> A1["AES-256-GCM"]
    C1 --> A2["ChaCha20-Poly1305"]
    C1 --> A3["HKDF + 分塊串流 AEAD"]

    Root --> C2["2. 非對稱簽章與解密"]
    C2 --> B1["Ed25519 (簽章)"]
    C2 --> B2["ECDSA P-256 (簽章)"]
    C2 --> B3["RSA-2048 PSS (簽章)"]
    C2 --> B4["RSA-2048 OAEP (解密)"]

    Root --> C3["3. 金鑰包裹 (Key Wrap)"]
    C3 --> D1["RFC 5649 AES-KWP"]

    Root --> C4["4. 雜湊與訊息驗證碼"]
    C4 --> E1["SHA-256 / SHA-512 雜湊鏈"]
    C4 --> E2["HMAC-SHA256 / SHA512"]

    Root --> C5["5. 分權與熵源"]
    C5 --> F1["Shamir's Secret Sharing"]
    C5 --> F2["CSPRNG (SecureRandom / TRNG)"]
```

### 安全目標對照矩陣（含本專案應用總覽）

| 演算法類型 | 機密性<br>（防竊聽） | 完整性<br>（防竄改） | 來源認證<br>（防偽造） | 不可否認性<br>（公鑰第三方可驗） | 代表演算法 | 本專案應用位置（`kms-module`） |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| **對稱 AEAD** | ✅ | ✅ | ✅（共享金鑰內） | ❌ | `AES-256-GCM`、`ChaCha20-Poly1305`、`AesGcmHkdfStreaming` | **✅ 模組 02, 03, 04, 07**（直接對稱、信封、串流與跨後端遷移） |
| **非對稱數位簽章** | ❌ | ✅ | ✅ | ✅ | `Ed25519`、`ECDSA P-256`、`RSA-PSS` | **✅ 模組 02, 05**（簽章、公鑰匯出與本地快取驗章） |
| **非對稱加密解密** | ✅ | ⚠️（OAEP 防選擇密文） | ❌ | ❌ | `RSA-OAEP-SHA256` | **✅ 模組 02, 05**（私鑰解密與 BYOK 包裹暫時金鑰） |
| **金鑰包裹** | ✅ | ✅（內建 AIV 檢核） | ✅（共享金鑰內） | ❌ | `RFC 5649 AES-KWP` | **✅ 模組 02**（BYOK 企業自有金鑰匯入混合包裹） |
| **雜湊函式** | ❌ | ✅（搭配雜湊鏈） | ❌ | ❌ | `SHA-256`、`SHA-512` | **✅ 模組 01, 08**（防竄改稽核雜湊鏈、分片雜湊；SHA-512 用於 Ed25519/HMAC） |
| **訊息驗證碼（MAC）** | ❌ | ✅ | ✅（共享金鑰內） | ❌ | `HMAC-SHA256`、`HMAC-SHA512` | **✅ 模組 02, 06**（高速驗簽與資料庫盲索引） |
| **秘密分享** | ✅（門檻以下零資訊） | ❌ | ❌ | ❌ | `Shamir's Secret Sharing` | **✅ 模組 01**（金庫初始化、門檻解封與 Rekey） |

---

## 2. 對稱認證加密（AEAD）

> **什麼是 AEAD（Authenticated Encryption with Associated Data）？**  
> 傳統對稱加密（如 AES-CBC）只負責「把明文變亂碼」，本身無法辨識密文是否被人篡改（若未額外實作 Encrypt-then-MAC，極易遭受 Padding Oracle 攻擊）。**AEAD** 在單一操作內同時產出**密文**與**認證標籤（Auth Tag）**，並允許額外綁定一段不加密但受防竄改保護的上下文資料 **AAD（Additional Authenticated Data）**（例如租戶 ID、訂單編號、金鑰路徑）。解密時只要密文、Nonce、Tag 或 AAD 任 1 個位元不同，便立刻驗章失敗且絕不釋出明文。

### 2.1 AES-256-GCM（NIST SP 800-38D）

> [!NOTE]
> **本專案應用（✅ 主力使用）**：`KeyAlgorithm.AES_256_GCM`（對應 OpenBao `aes256-gcm96`）
> * **使用模組**：**模組 02**（對稱 KEK 建鑰／輪換）、**模組 03**（`/api/v1/kms/crypto/encrypt`、`/decrypt`、`/rewrap`）、**模組 04**（`/api/v1/kms/envelope/seal`、`/open` 本地 DEK 加密）、**模組 07**（`/api/v1/kms/routing/migrate` 跨後端密文遷移）。
> * **落點**：OpenBao Transit Engine 與本地 [JcaAndTinkLocalAeadEngine.java](../../src/main/java/com/kms/module/infrastructure/crypto/JcaAndTinkLocalAeadEngine.java)。

* **定位**：伺服器端對稱認證加密的黃金標準，受現代 CPU 硬體指令（x86 **AES-NI** / ARMv8 Crypto Extensions ＋ **CLMUL**）直接加速，並原生符合 FIPS 140-3 合規要求。
* **標準參數**：256-bit Key（14 輪 AES 替代－置換網路 SPN）、96-bit（12-byte）Nonce、128-bit（16-byte）Auth Tag。

#### 運作原理（CTR 加密 ＋ GHASH 認證）

```mermaid
flowchart LR
    K["256-bit Key"] --> CTR["AES-CTR 計數器模式<br/>Nonce || Counter (2, 3, ...)"]
    P["明文 Plaintext"] --> XOR["XOR"]
    CTR --> XOR --> C["密文 Ciphertext"]

    AAD["明文上下文 AAD"] --> GHASH["GHASH<br/>GF(2^128) 多項式乘法"]
    C --> GHASH
    LEN["len(AAD) || len(C)"] --> GHASH
    GHASH --> TAG["XOR AES(Key, Nonce||1)<br/>➔ 128-bit Auth Tag"]
```

1. **加密階段（CTR 模式）**：將 `Nonce || Counter` 送入 AES 產出偽隨機密鑰流，與明文做 XOR 產生密文（免填充 Padding、可高度平行化）。
2. **認證階段（GMAC / GHASH）**：將 **AAD**、**密文**與兩者長度送入有限體 $GF(2^{128})$ 乘法雜湊（GHASH），再與第 1 個計數器區塊做 XOR，產出 128-bit Auth Tag。

#### 致命紅線：Nonce 絕對不可在同一把金鑰下重複
* 若同一把金鑰 $K$ 與相同 Nonce 加密兩段明文 $P_1, P_2$：
  1. $C_1 \oplus C_2 = P_1 \oplus P_2$，直接洩漏兩段明文的異或關係。
  2. 觸發 **Forbidden Attack**：攻擊者可由兩筆 GHASH 聯立方程解出認證子金鑰 $H$，從此**能任意偽造合法密文與認證標籤**。
* **數學界線（NIST SP 800-38D）**：當 96-bit Nonce 採隨機產生時，依據生日悖論，單把金鑰加密次數須遠低於 $2^{32}$ 次；實務上應對單把資料金鑰（DEK）設定明確的時間、筆數與位元組輪換上限。

---

### 2.2 ChaCha20-Poly1305（RFC 8439）

> [!NOTE]
> **本專案應用（✅ 已支援）**：`KeyAlgorithm.CHACHA20_POLY1305`（對應 OpenBao `chacha20-poly1305`）
> * **使用模組**：**模組 02**（建立對稱 KEK 時可選）、**模組 03**（`/api/v1/kms/crypto/encrypt`、`/decrypt`、`/rewrap`）、**模組 07**（跨後端遷移）。
> * **落點**：OpenBao Transit Engine 與記憶體引擎 [InMemoryKeyStore.java](../../src/main/java/com/kms/module/infrastructure/memory/InMemoryKeyStore.java)（無 AES-NI 硬體加速環境的對稱加密備選方案）。

* **定位**：Google、Cloudflare、TLS 1.3 與 WireGuard 廣泛採用的現代 AEAD，特別適合**缺乏 AES 硬體加速指令集的環境（舊型容器、ARM 邊緣節點、行動端）**。
* **標準參數**：256-bit Key、96-bit Nonce、128-bit Poly1305 Tag。

#### 運作原理
1. **ChaCha20（加密）**：將 256-bit 金鑰、32-bit 區塊計數器與 96-bit Nonce 排成 $4 \times 4$ 的 32-bit 矩陣，執行 20 輪（10 個雙輪）僅由 **ARX（Add 32-bit 加法、Rotate 位元旋轉、XOR 異或）** 構成的 Quarter-Round 運算產生密鑰流。
2. **Poly1305（認證）**：以 ChaCha20 第 0 塊衍生出的一次性 256-bit 金鑰 $(r, s)$，於質數 $2^{130}-5$ 模數下對 AAD 與密文計算多項式認證標籤。

#### 天生抗快取計時側信道（Cache-Timing Resistant）
* 純軟體實作的 AES 往往依賴查表（S-Box Lookup），容易因 CPU Cache Hit/Miss 的奈秒時間差洩漏金鑰；ChaCha20 全程只用固定時間的 ARX 指令，不依賴記憶體查表，在純軟體環境中既快又安全。

#### AES-256-GCM vs ChaCha20-Poly1305 橫向比較

| 比較項目 | AES-256-GCM | ChaCha20-Poly1305 |
| :--- | :--- | :--- |
| **加密結構** | 分組加密（CTR 模式）＋ GHASH | 串流加密（ARX 矩陣）＋ Poly1305 |
| **具 AES-NI 硬體加速效能** | **極快（硬體指令直接執行）** | 快 |
| **純軟體環境效能** | 較慢且須小心查表側信道 | **快 2～3 倍且天生常數時間** |
| **Nonce 重用後果** | 災難性（同時喪失機密性與認證性） | 災難性（同時喪失機密性與認證性） |
| **合規標準（FIPS 140-3）** | **原生通過** | 部分金融／政企規格未列首選 |

---

### 2.3 HKDF ＋ 大檔案串流 AEAD（Google Tink `AesGcmHkdfStreaming`）

> [!NOTE]
> **本專案應用（✅ 主力使用）**：Google Tink 1.16.0 `AesGcmHkdfStreaming`（預設 64 KiB 分塊 ＋ 每檔一次性 DEK）
> * **使用模組**：**模組 04**（`POST /api/v1/kms/envelope/stream/seal` 與 `/stream/open` 大檔案上傳分塊加解密）。
> * **落點**：[JcaAndTinkLocalAeadEngine.java](../../src/main/java/com/kms/module/infrastructure/crypto/JcaAndTinkLocalAeadEngine.java) 搭配 [KmsEnvelopeCodec.java](../../src/main/java/com/kms/module/application/shared/security/KmsEnvelopeCodec.java)（`KMSS` 串流檔頭）。

* **為什麼單次 AES-GCM 不適合大檔案？**  
  標準 AES-GCM 只有一個位於檔尾的 16-byte Tag。解密端必須將整份檔案讀完並驗證完最後 16 bytes 才能確認前段內容未被竄改，遇到數百 MB～GB 級檔案必然造成記憶體溢位（OOM）；但若開發者自行以迴圈切塊各自跑獨立 AES-GCM，又會產生「**調換區段順序、刪除中間區段、截斷檔案尾巴**」三大漏洞。

#### 運作原理（OAE2 分塊串流協定）

```mermaid
flowchart TB
    DEK["256-bit 一次性檔案 DEK"] --> HKDF["HKDF-HMAC-SHA256<br/>(Extract + Expand)"]
    SALT["檔案標頭隨機 Salt"] --> HKDF
    AAD["檔案層級 AAD"] --> HKDF
    HKDF --> DK["衍生單檔子金鑰 Derived Key"]

    DK --> S0["Segment 0<br/>Nonce = Prefix || 0x00000000 || 0x00"]
    DK --> S1["Segment 1<br/>Nonce = Prefix || 0x00000001 || 0x00"]
    DK --> SN["Last Segment N<br/>Nonce = Prefix || N || 0x01 (末塊旗標)"]
```

1. **HKDF（RFC 5869，HMAC-based Key Derivation Function）**：
   * **Extract**：$\text{PRK} = \operatorname{HMAC-SHA256}(\text{salt}, \text{IKM})$，將輸入金鑰濃縮成均勻分佈的偽隨機金鑰。
   * **Expand**：$\text{OKM} = \operatorname{HMAC-SHA256}(\text{PRK}, \text{info} \parallel \text{counter})$，把 `AAD` 綁定進 `info` 衍生單檔專屬子金鑰。
2. **確定性區段 Nonce 結構**：
   * 每個區段（常見 64 KiB）的 12-byte Nonce 由 `7-byte 隨機前綴 || 4-byte 遞增區段序號 || 1-byte 末塊旗標` 組成。
   * **重排區段** ➔ 序號不符 ➔ AES-GCM Tag 驗證失敗。
   * **刪除中間區段** ➔ 後續序號斷層 ➔ Tag 驗證失敗。
   * **截斷檔尾** ➔ 讀到 EOF 時最後一塊末塊旗標不是 `0x01` ➔ 驗證失敗。
   * **記憶體特性**：無論檔案多大，串流加解密皆維持數十～數百 KB 常數級記憶體佔用。

---

## 3. 非對稱數位簽章與解密

> **核心差異**：對稱加密的雙方共用同一把秘密金鑰；非對稱密碼學擁有一對數學關聯的**私鑰（Private Key，嚴格保護不外流）**與**公鑰（Public Key，可公開分發並供第三方獨立驗章或加密）**。

### 3.1 Ed25519（RFC 8032 / RFC 8410）

> [!NOTE]
> **本專案應用（✅ 數位簽章首選）**：`KeyAlgorithm.ED25519`（對應 OpenBao `ed25519`）
> * **使用模組**：**模組 02**（建立／輪換簽章金鑰）、**模組 05**（`POST /api/v1/kms/asymmetric/sign`、`GET /public-key`、`POST /verify` 本地公鑰快取驗章）。
> * **落點**：OpenBao Transit 簽章 ＋ [PublicKeyFormatNormalizer.java](../../src/main/java/com/kms/module/infrastructure/crypto/PublicKeyFormatNormalizer.java)（自動補 RFC 8410 12B 前綴轉 44B SPKI）＋ [JcaLocalSignatureVerifier.java](../../src/main/java/com/kms/module/infrastructure/crypto/JcaLocalSignatureVerifier.java)。

* **定位**：現代數位簽章首選（廣泛見於 SSH、TLS 1.3、Signal、區塊鏈與現代 JWT）。
* **數學基礎**：建立在素數 $p = 2^{255} - 19$ 之 Twisted Edwards 曲線（Curve25519）上的 **EdDSA**，搭配 **SHA-512**。
* **標準大小**：私鑰種子 32 bytes、原始公鑰 **32 bytes**（標準 X.509 SPKI PEM/DER 加上 RFC 8410 OID `1.3.101.112` 12-byte 標頭後為 **44 bytes**）、簽章固定 **64 bytes**。

#### 三大工程優勢
1. **確定性簽章（Deterministic Signing）**：改由 $\operatorname{SHA-512}(\text{私鑰衍生前綴} \parallel \text{訊息})$ 確定性導出簽章隨機參數 $r$，**完全不依賴外部亂數產生器**，從數學根源消滅 ECDSA 因亂數故障導致私鑰外洩的風險。
2. **效能與尺寸俱佳**：簽章／驗章速度大幅快過 RSA-2048，且 64-byte 短簽章對網路封包極度友善。
3. **免疫曲線邊界側信道**：Twisted Edwards 曲線具備完備加法公式（Complete Addition Formula），避免一般橢圓曲線實作中點加倍／無窮遠點條件分支造成的計時側信道漏洞。

---

### 3.2 ECDSA P-256 ＋ SHA-256（NIST FIPS 186-5）

> [!NOTE]
> **本專案應用（✅ 已支援）**：`KeyAlgorithm.EC_P256_SHA256`（對應 OpenBao `ecdsa-p256`）
> * **使用模組**：**模組 02**（簽章金鑰生命週期）、**模組 05**（`/api/v1/kms/asymmetric/sign` 與 `/verify`，同時支援原始訊息與 `prehashed = true` 32B 摘要預雜湊簽章）。
> * **落點**：OpenBao Transit 簽章 ＋ 本地 [JcaLocalSignatureVerifier.java](../../src/main/java/com/kms/module/infrastructure/crypto/JcaLocalSignatureVerifier.java)。

* **定位**：企業、金融、WebAuthn（Passkey）、TLS 憑證與各家雲端 KMS 相容度最廣的橢圓曲線簽章（JWT 稱 `ES256`）。
* **數學基礎**：NIST 標準 Weierstrass 曲線 `secp256r1`（又名 `prime256v1`），安全性立基於橢圓曲線離散對數問題（ECDLP）。
* **標準大小**：256-bit 金鑰強度約等同於 RSA-3072；簽章為兩組 256-bit 整數 $(r, s)$（ASN.1 DER 編碼約 70～72 bytes，IEEE P1363 固定 64 bytes）。

#### 核心原理與經典教訓
* 簡化公式：先計算訊息摘要 $z = \operatorname{SHA-256}(m)$，抽取秘密隨機數 $k \in [1, n-1]$，算點 $(x_1, y_1) = k \cdot G$，取 $r = x_1 \bmod n$，再算 $s = k^{-1}(z + r \cdot d) \bmod n$（$d$ 為私鑰）。
* **Sony PlayStation 3 破解教訓**：只要兩次不同訊息簽章重複使用了同一個 $k$（表現為簽章 $r$ 值相同），任何人都能從公開的 $(z_1, r, s_1)$ 與 $(z_2, r, s_2)$ 算得 $k = (z_1 - z_2)(s_1 - s_2)^{-1} \bmod n$，進而**直接還原完整私鑰 $d$**！因此 ECDSA 必須仰賴高品質 CSPRNG 或 RFC 6979 確定性 $k$，並將私鑰集中於安全引擎內運算。
* **原始訊息 vs 預雜湊（Prehashed）**：簽章流程只使用訊息的 32-byte SHA-256 摘要 $z$；遇到大檔時客戶端可先在本地算完 SHA-256 再僅傳送 32 bytes 簽章，節省網路頻寬。

---

### 3.3 RSA-2048 PSS ＋ SHA-256（RFC 8017 `RSASSA-PSS`）

> [!NOTE]
> **本專案應用（✅ 已支援）**：`KeyAlgorithm.RSA_PSS_2048_SHA256`（對應 OpenBao `rsa-2048`，鎖定 `MGF1-SHA256`、`saltLength = 32`）
> * **使用模組**：**模組 02**（簽章金鑰管理）、**模組 05**（`/api/v1/kms/asymmetric/sign`、`/public-key`、`/verify`，滿足傳統 RSA 生態與政企簽章相容）。
> * **落點**：OpenBao Transit（`signature_algorithm=pss`）＋ 本地 [JcaLocalSignatureVerifier.java](../../src/main/java/com/kms/module/infrastructure/crypto/JcaLocalSignatureVerifier.java)。

* **定位**：需相容傳統 RSA 生態或特定政企標準時的**現代安全 RSA 簽章**（JWT 稱 `PS256`）。
* **數學基礎**：大整數質因數分解困難問題（$N = p \times q$，模數 2048 bits，滿足 $e \cdot d \equiv 1 \pmod{\phi(N)}$）。

#### 為什麼必須使用 PSS 填充而非 PKCS#1 v1.5？
* **教科書式 RSA（直接 $m^d \bmod N$）**：具有乘法同態性（$\text{Sign}(m_1)\times\text{Sign}(m_2) = \text{Sign}(m_1 m_2)$），完全不安全。
* **舊式 PKCS#1 v1.5 簽章**：填充結構固定且缺乏嚴格安全證明，歷史上多次因實作解析漏洞遭受 Bleichenbacher `e=3` 偽造攻擊。
* **RSA-PSS（Probabilistic Signature Scheme）**：每次簽章隨機引入一段 **Salt（建議等於雜湊輸出長度，SHA-256 為 32 bytes）**，透過 **MGF1-SHA256** 遮罩編碼後再以私鑰模冪運算。同一份訊息簽兩次結果不同、但都能通過公鑰驗證，具備嚴格可證明安全性。

---

### 3.4 RSA-2048 OAEP ＋ SHA-256（RFC 8017 `RSAES-OAEP`）

> [!NOTE]
> **本專案應用（✅ 已支援，並用於 BYOK 包裹）**：`KeyAlgorithm.RSA_OAEP_2048_SHA256`（顯式鎖定 `MGF1ParameterSpec.SHA256`）
> * **使用模組**：**模組 02**（BYOK 匯入流程中以 OpenBao **RSA-4096** OAEP-SHA256 公鑰包裹暫時 AES 金鑰）、**模組 05**（`GET /api/v1/kms/asymmetric/public-key` 供外部加密、`POST /api/v1/kms/asymmetric/decrypt` 由 KMS 私鑰解密）。
> * **落點**：OpenBao Transit（`oaep`）、[SpringVaultOpenBaoTransitKeyClient.java](../../src/main/java/com/kms/module/infrastructure/openbao/client/impl/SpringVaultOpenBaoTransitKeyClient.java) 與 [InMemoryKeyStore.java](../../src/main/java/com/kms/module/infrastructure/memory/InMemoryKeyStore.java)。

* **定位**：非對稱加密／私鑰解密方案（典型場景：無私鑰的外部端點以公鑰加密小段憑證或對稱金鑰後回傳，由後端安全引擎以私鑰解密）。
* **單次明文長度上限**：
  $$\text{MaxPlaintextBytes} = k - 2 \cdot hLen - 2$$
  對於 **RSA-2048（$k = 256$ bytes）＋ SHA-256（$hLen = 32$ bytes）**，單次最多僅能加密 **$256 - 64 - 2 = 190$ bytes**。若需加密較長資料，須改用「RSA-OAEP 加密一次性對稱金鑰 ＋ AES-GCM 加密本體」的**混合加密**。

#### 運作原理與跨平台陷阱
* **2 輪 Feistel 隨機化遮罩**：產生隨機 `seed` 與資料區塊 `DB`（含明文與標籤雜湊 `lHash`），透過 `MGF1` 交錯遮罩（`maskedDB = DB XOR MGF1(seed)`、`maskedSeed = seed XOR MGF1(maskedDB)`）後執行 RSA 公鑰運算，徹底免疫舊式 PKCS#1 v1.5 的 **Bleichenbacher Padding Oracle（百萬訊息選擇密文攻擊）**，達到 IND-CCA2 安全強度。
* **JDK 經典相容性陷阱**：Java 呼叫 `Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")` 若未傳入明確的 `OAEPParameterSpec`，JDK 預設會將 `MGF1` 退回 **SHA-1**，導致與 OpenSSL／OpenBao（預設 MGF1-SHA256）無法互通且雜湊強度降級；實務上務必顯式指定 `MGF1ParameterSpec.SHA256`。

### 三種數位簽章演算法橫向比較

| 比較項目 | Ed25519 | ECDSA P-256 (`ES256`) | RSA-2048 PSS (`PS256`) |
| :--- | :---: | :---: | :---: |
| **等效安全強度** | ~128-bit | ~128-bit | ~112-bit |
| **公鑰大小** | **32 B**（SPKI 44 B） | 65 B（SPKI 91 B） | 294 B（SPKI） |
| **簽章大小** | **64 B** | 64～72 B | 256 B |
| **簽章速度** | **極快** | 快 | 慢 |
| **驗章速度** | **快** | 中 | **極快**（公鑰 $e=65537$ 小） |
| **是否依賴簽章隨機數** | **否（確定性，最安全）** | 是（$k$ 重用即洩私鑰） | 是（Salt 保護，不洩私鑰） |
| **現代系統推薦度** | ⭐⭐⭐⭐⭐ 首選 | ⭐⭐⭐⭐ 金融／合規首選 | ⭐⭐⭐ 傳統 RSA 相容 |

---

## 4. 金鑰包裹（Key Wrapping）：RFC 5649 AES-KWP

> [!NOTE]
> **本專案應用（✅ 用於 BYOK 匯入）**：JDK `AESWrapPad`（RFC 5649）搭配 OpenBao RSA-4096 OAEP-SHA256
> * **使用模組**：**模組 02**（`POST /api/v1/kms/keys/import` 企業自有金鑰安全匯入）。
> * **落點**：[SpringVaultOpenBaoTransitKeyClient.java](../../src/main/java/com/kms/module/infrastructure/openbao/client/impl/SpringVaultOpenBaoTransitKeyClient.java) 負責本地產生 256-bit 暫時 AES 金鑰、執行雙層混合包裹並於 `finally` 立即清零。

* **什麼是 Key Wrap？為什麼包裹金鑰不直接用普通 AES-CBC？**  
  在 **BYOK（Bring Your Own Key）** 場景中，被加密傳輸的對象是另一把高價值金鑰（如對稱金鑰或長達數百～上千 bytes 的 PKCS#8 非對稱私鑰）。**AES-KWP（AES Key Wrap with Padding，RFC 5649）** 是 NIST SP 800-38F 標準化的確定性認證金鑰包裹演算法：
  1. **任意長度填充**：將待包裹金鑰右側補 `0x00` 至 8-byte（64-bit）倍數（克服舊版 RFC 3394 僅支援 8-byte 倍數的限制）。
  2. **內建 64-bit 完整性前綴（AIV）**：開頭拼接固定魔術數 `0xA65959A6` 與 32-bit 原始明文長度。
  3. **6 輪 AES 全區塊雙向擴散**：解包時只要 `AIV` 魔術數、填充零位元組或原始長度有任何 1 bit 異常即判定解包失敗，**無需額外 Nonce** 即可同時確保機密性與完整性。

#### 混合金鑰包裹（Hybrid Key Wrapping）通用模型

因 RSA-OAEP 單次明文有長度上限（無法直接包裹大型 RSA PKCS#8 私鑰），業界標準（OpenBao / AWS KMS / GCP KMS / Azure Key Vault）皆採用 **RSA-OAEP ＋ AES-KWP 雙層混合包裹**：

```mermaid
sequenceDiagram
    participant Client as 匯入端 (本地記憶體)
    participant KMS as KMS / HSM 目標端

    Client->>KMS: 1. 取得目標端專屬 Wrapping Public Key (如 RSA-4096)
    Note over Client: 2. 產生 256-bit 一次性 Ephemeral AES Key
    Note over Client: 3. 用 AES-KWP (RFC 5649) 包裹待匯入之目標金鑰<br/>➔ wrappedTargetKey (無長度限制)
    Note over Client: 4. 用 RSA-OAEP-SHA256 加密 Ephemeral AES Key<br/>➔ wrappedEphemeralKey
    Client->>KMS: 5. 傳送 wrappedEphemeralKey || wrappedTargetKey
    Note over Client: 6. 立即於記憶體覆寫清零目標原鑰與 Ephemeral Key
    Note over KMS: 7. 私鑰解出 Ephemeral Key ➔ AES-KWP 驗簽解包並安全入庫
```

---

## 5. 雜湊函式、防竄改雜湊鏈與訊息驗證碼（MAC）

### 5.1 SHA-256 / SHA-512（FIPS 180-4, SHA-2 家族）

> [!NOTE]
> **本專案應用（✅ 核心防竄改底座）**：
> * **SHA-256**：用於 **模組 08** 全系統安全稽核防竄改雜湊鏈（`kms_audit_log.prev_hash` / `entry_hash` 與離線 JSONL 驗鏈），亦用於 **模組 01** 記憶體保險箱分片雜湊比對、**模組 05** ECDSA/RSA 簽章與 OAEP 雜湊。
> * **SHA-512**：作為 **模組 05** `Ed25519` 內部雜湊與 **模組 06** `HMAC_SHA512` 之底層演算法。
> * **落點**：[CanonicalAuditJsonSerializer.java](../../src/main/java/com/kms/module/infrastructure/audit/CanonicalAuditJsonSerializer.java) 與 [JpaAuditTrailRepositoryAdapter.java](../../src/main/java/com/kms/module/infrastructure/adapter/audit/JpaAuditTrailRepositoryAdapter.java)。

* **定位**：單向密碼學雜湊函式，將任意長度輸入壓縮為固定長度指紋（**SHA-256 為 32 bytes / 64 hex 字元**；**SHA-512 為 64 bytes / 128 hex 字元**）。
* **核心安全性質**：
  1. **抗前像性（Pre-image Resistance）**：已知雜湊值 $h$，無法反推輸入 $m$。
  2. **抗第二前像性（Second Pre-image Resistance）**：已知 $m_1$，無法構造 $m_2 \ne m_1$ 使 $H(m_2) = H(m_1)$。
  3. **抗碰撞性（Collision Resistance）**：實務算力下無法找到任何相異輸入產出相同雜湊（註：MD5 與 SHA-1 均已被實際碰撞攻破）。
  4. **雪崩效應（Avalanche Effect）**：輸入改動 1 bit，輸出約有一半 bits 劇烈翻轉。

#### 進階結構：防竄改雜湊鏈（Tamper-Evident Hash Chain）

單純對單筆日誌計算 SHA-256 無法防止攻擊者「改完欄位後順手重算該筆雜湊」或「刪除整行紀錄」；**雜湊鏈**將每筆紀錄與前一筆雜湊強綁定：

```mermaid
flowchart LR
    G["Genesis<br/>0000...0000 (64 個 0)"] --> E1["Seq #1<br/>hash1 = SHA256(Genesis | Canonical1)"]
    E1 --> E2["Seq #2<br/>hash2 = SHA256(hash1 | Canonical2)"]
    E2 --> E3["Seq #3<br/>hash3 = SHA256(hash2 | Canonical3)"]
```

$$\text{entryHash}_n = \operatorname{hex}\!\left(\operatorname{SHA-256}\!\left(\text{prevHash}_n \parallel \text{"|"} \parallel \text{CanonicalData}_n\right)\right)$$

* 搭配**確定性序列化**（如欄位依字母順序排列之 Canonical JSON），只要歷史中任一筆紀錄遭修改 1 字元或刪除 1 行，從該筆起往後整條鏈的 `prevHash` 與重算結果皆會立即斷裂，驗證程式能精確定位第一筆異常序號。

---

### 5.2 HMAC-SHA256 / HMAC-SHA512（RFC 2104）

> [!NOTE]
> **本專案應用（✅ 已支援）**：`KeyAlgorithm.HMAC_SHA256`（32B 金鑰）與 `KeyAlgorithm.HMAC_SHA512`（64B 金鑰）
> * **使用模組**：**模組 02**（MAC 金鑰生命週期）、**模組 06**（`POST /api/v1/kms/mac/sign` 與 `/mac/verify` 常數時間驗簽與資料庫盲索引）、**模組 04**（Google Tink 串流加密內部 HKDF-HMAC-SHA256 金鑰衍生）。
> * **落點**：OpenBao `/v1/transit/hmac` 與 [InMemoryKeyStore.java](../../src/main/java/com/kms/module/infrastructure/memory/InMemoryKeyStore.java)（驗證強制使用 `MessageDigest.isEqual`）。

* **定位**：帶密鑰的訊息驗證碼（Keyed-Hash Message Authentication Code），用於高速防竄改驗簽與可搜尋加密盲索引。
* **為什麼不能直接寫 `SHA256(secret + message)`？**  
  SHA-256 採 Merkle–Damgård 壓縮結構，直接前綴拼接金鑰會遭受**長度延伸攻擊（Length Extension Attack）**：攻擊者不知 `secret`，卻能從 `SHA256(secret || msg)` 繼續推導出 `SHA256(secret || msg || padding || extra)`！

#### HMAC 雙層結構如何徹底阻斷長度延伸攻擊？

$$\operatorname{HMAC}(K, m) = H\!\Big((K' \oplus \text{opad}) \;\parallel\; H\!\big((K' \oplus \text{ipad}) \parallel m\big)\Big)$$

* 先將金鑰 $K'$ 與內層常數 `ipad`（重複 `0x36`）異或後對訊息做內層雜湊，再將結果與外層常數 `opad`（重複 `0x5c`）異或後做外層雜湊，徹底封鎖內部壓縮狀態外洩。

#### 兩大工程實務關鍵
1. **常數時間比對（Constant-Time Comparison）**：  
   若用一般 `Arrays.equals` 或字串 `equals` 驗證 MAC，會在第一個不符位元組提早返回 `false`，攻擊者透過大量量測微／奈秒回應時間差可逐位元組猜出正確 MAC（**計時側信道攻擊**）。驗證端必須一律使用 `MessageDigest.isEqual(expected, actual)`。
2. **可搜尋加密盲索引（Blind Index）**：  
   敏感欄位（如手機、身分證）經 AES-GCM 隨機 Nonce 加密後無法直接 `WHERE` 精準查詢；可額外存入以獨立密鑰計算的 `HMAC-SHA256(field)` 作為索引欄。因 HMAC 具確定性且受高熵密鑰保護，既支援資料庫索引精準搜尋，又徹底防禦字典與彩虹表反查。

---

## 6. 門檻秘密分享與密碼學安全亂數

### 6.1 Shamir's Secret Sharing（SSS, 門檻秘密分享）

> [!NOTE]
> **本專案應用（✅ 保險箱根基）**：`K-of-N` 門檻解封分片機制
> * **使用模組**：**模組 01**（`POST /api/v1/kms/barrier/init`、`/unseal`、`/rekey/start`、`/rekey/submit`）。
> * **落點**：OpenBao `/v1/sys/*` Barrier 引擎與零依賴記憶體引擎 [InMemoryBarrierStore.java](../../src/main/java/com/kms/module/infrastructure/memory/InMemoryBarrierStore.java)。

* **定位**：資訊理論級的秘密分權保管演算法，將一把高價值根金鑰拆分為 $N$ 份分片並設定門檻 $K$（例如 **3-of-5**）：**湊足任意 $K$ 份即可 100% 還原秘密；持有 $K-1$ 份或更少時，對秘密的資訊洩漏量嚴格為 0**（即使面對無限算力也無法縮小猜測空間）。

#### 白話幾何直覺（多項式插值）
* **2 點決定一條直線（1 次多項式），3 點決定一條拋物線（2 次多項式），$K$ 點唯一決定一條 $K-1$ 次多項式**。
* 假設秘密為 $S = 42$，門檻 $K = 3$、總份數 $N = 5$：
  1. 隨機挑選 $K-1 = 2$ 個係數（如 $a_1 = 7, a_2 = 3$），於有限體 $GF(p)$ 上建立多項式：
     $$f(x) = 42 + 7x + 3x^2 \pmod p$$
     其中常數項 $f(0) = 42$ 即為秘密本身。
  2. 分別代入 $x = 1, 2, 3, 4, 5$ 取得 5 個點 $(1, f(1)), \dots, (5, f(5))$ 分發給 5 位保管人。
  3. 任取 **3 個點**，即可透過**拉格朗日插值法（Lagrange Interpolation）**唯一還原多項式並求得 $f(0) = 42$。
  4. 若僅握有 **2 個點**，通過這 2 點的拋物線有無數條，與 $y$ 軸交點 $f(0)$ 可以是有限體內的任何數字且機率完全均等。

---

### 6.2 CSPRNG（密碼學安全偽隨機數產生器）

> [!NOTE]
> **本專案應用（✅ 全系統基礎設施）**：OpenBao `/v1/sys/tools/random` 與 JDK `SecureRandom`
> * **使用模組**：**模組 06**（`POST /api/v1/kms/random/bytes` 對外提供 8～1024 bytes 高熵安全亂數），並於內部支援 **模組 01**（Root Key／分片）、**模組 02**（BYOK 暫時金鑰）、**模組 04**（DEK／96-bit AEAD Nonce）與 **模組 05**（RSA-PSS Salt）。
> * **落點**：[OpenBaoMacAndRandomProviderAdapter.java](../../src/main/java/com/kms/module/infrastructure/adapter/mac/OpenBaoMacAndRandomProviderAdapter.java) 與 [InMemoryMacAndRandomProviderAdapter.java](../../src/main/java/com/kms/module/infrastructure/adapter/mac/InMemoryMacAndRandomProviderAdapter.java)。

* **為什麼絕對不可使用 `java.util.Random` / `Math.random()` 生成金鑰、Nonce 或 Token？**  
  一般 PRNG（如線性同餘 LCG）僅追求統計均勻分佈而非不可預測性；`java.util.Random` 內部狀態僅 48 bits，攻擊者觀測連續 2 個 32-bit 輸出即可在毫秒內反推種子並預測全部未來亂數。
* **CSPRNG（JDK `SecureRandom`、Linux `getrandom()` / `/dev/urandom`、硬體 TRNG）** 必須同時滿足：
  1. **前向不可預測性（Next-Bit Test）**：已知歷史全部輸出位元，猜測下一個位元的勝率仍不可顯著高於 50%。
  2. **狀態折衷抵抗（Backtracking Resistance）**：即使某一瞬間內部狀態外洩，亦無法反推過去已生成的歷史亂數。

---

## 7. 密碼學工程常見地雷（Anti-Patterns 速查）

| 編號 | 常見錯誤做法 | 真實安全風險 | 正確工程實踐 |
| :-: | :--- | :--- | :--- |
| **1** | **AEAD 重複使用相同 `(Key, Nonce)`** | 同時洩漏明文 XOR 並觸發 GCM Forbidden Attack（可偽造任意合法密文） | 每次加密由 CSPRNG 產生獨立 96-bit Nonce，並為單把 DEK 設時間／筆數／位元組配額 |
| **2** | **使用 AES-ECB 或未加認證的 AES-CBC** | ECB 暴露明文紋理；CBC 易遭 Padding Oracle 逐位元組還原明文 | 一律選用 AEAD（`AES-256-GCM`、`ChaCha20-Poly1305`）並綁定業務 AAD |
| **3** | **同一把金鑰混用於多種用途（如簽章兼解密）** | 跨演算法交互可能使簽章介面淪為解密 Oracle 或洩漏私鑰 | 嚴守單一用途隔離原則，不同用途一律建立獨立金鑰 |
| **4** | **用 `String.equals()` 或 `Arrays.equals()` 驗證 MAC** | 短路比對產生奈秒級時間差，引發計時側信道攻擊 | 一律使用常數時間比對（如 `MessageDigest.isEqual`） |
| **5** | **自行用迴圈切塊對大檔做獨立 AES-GCM** | 攻擊者可調換區塊、刪除中間塊或截斷檔尾而驗章仍通過 | 採用標準串流 AEAD（OAE2 / Tink `AesGcmHkdfStreaming`）綁定序號與末塊旗標 |
| **6** | **Java `RSA-OAEP-SHA256` 未顯式設定 `MGF1-SHA256`** | JDK 預設 MGF1 退回 SHA-1，與 OpenSSL／OpenBao 解密失敗且強度降級 | 顯式傳入 `OAEPParameterSpec` 鎖定 `MGF1ParameterSpec.SHA256` |
| **7** | **直接用 `SHA-256(手機號碼)` 當資料庫索引** | 輸入空間極小，攻擊者數秒即可透過彩虹表反查全部原始個資 | 改以高熵密鑰計算 `HMAC-SHA256` 作為盲索引（Blind Index） |
| **8** | **把敏感明文或金鑰存於不可變 `String`** | `String` 無法覆寫清除且長駐 Heap／String Pool，Memory Dump 即外洩 | 使用可變 `byte[]`（封裝為 `AutoCloseable`）並於 `finally` 強制填滿 `0x00` |
