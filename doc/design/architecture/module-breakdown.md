# KMS Module 業務功能模組切分總覽（Business Capability Breakdown）

> **架構總覽**：[kms-module-architecture.md](./kms-module-architecture.md)  
> **模組關係全景**：[module-relationships.md](./module-relationships.md)（01 保險箱 vs. 02 金鑰生命週期 vs. 03~06 加解密運算）  
> **JPA Entity 設計**：[persistence-entity-design.md](../specs/persistence-entity-design.md)（選配非機密目錄與稽核表規格）  
> **技術選型指南**：[tech-stack-java-springboot4-openbao.md](../specs/tech-stack-java-springboot4-openbao.md)  
> **切分原則**：**純以 KMS 業務功能能力（Vertical Business Capabilities）切分**，以 **Java（JDK 21/25）+ Spring Boot 4.1.0 + OpenBao（MPL-2.0）** 為實作基準。  
> 每個業務功能模組皆包含 `application`（Port、DTO、編排）+ `infrastructure`（OpenBao 與應用側 Adapter），**不包含 `domain` 層**（未來升級微服務時由外部補上 Domain Layer）。

---

## 1. KMS 八大業務功能模組地圖

```mermaid
flowchart TB
    subgraph Governance["一、保險箱與金鑰管理 (底層由 OpenBao Sys / Transit 支撐)"]
        F1["01. 金鑰保險箱與解封管理\n(Init / Shamir Unseal / Seal / Rekey)"]
        F2["02. 金鑰生命週期與匯入管理\n(建鑰 / 輪換 / 停用 / 清除 / BYOK)"]
    end

    subgraph Crypto["二、密碼學核心業務能力 (OpenBao + Java 應用側加速)"]
        F3["03. 對稱加解密與無明文重加密\n(Transit AEAD / AAD / Rewrap)"]
        F4["04. 信封加密與大檔案串流加密\n(OpenBao DataKey + Caffeine DEK快取 + Tink 串流)"]
        F5["05. 非對稱加密、數位簽章與公鑰管理\n(OpenBao 簽章 + Caffeine 本地公鑰驗章)"]
        F6["06. 訊息驗證碼與安全隨機數\n(Transit HMAC / CSPRNG Random)"]
    end

    subgraph Platform["三、保護等級擴充與稽核合規"]
        F7["07. 多保護等級與跨後端遷移\n(OpenBao / Software / HSM / GCP / Remote 雙讀單寫)"]
        F8["08. 操作稽核與防竄改追蹤\n(OpenBao Audit + Java 應用層脫敏與 Hash Chain)"]
    end

    Crypto --> Governance
    Crypto --> Platform
    Governance --> Platform
```

---

## 2. 八大業務功能模組一覽表

| 編號 | 業務功能模組 | OpenBao 原生支撐 | `kms-module` (Java/SB4.1) 增值能力 | 詳細規格文件 | 階段 |
| :---: | :--- | :--- | :--- | :--- | :---: |
| **01** | **金鑰保險箱與解封管理** | `/v1/sys/init`, `/unseal`, `/seal`, `/rekey`（Shamir & Auto-Unseal） | `BarrierPort` 封裝 + `seal()` 聯動清零 Java 本地 DEK 快取 | [01-vault-seal.md](../modules/01-vault-seal.md) | M1 |
| **02** | **金鑰生命週期與匯入管理** | `/v1/transit/keys/*`（建鑰、輪換、版本門檻、BYOK 匯入、刪除） | `KeyMaterialPort` + `KeyRef` 路徑映射 + 狀態變更即時清快取 | [02-key-lifecycle.md](../modules/02-key-lifecycle.md) | M1 / M3 |
| **03** | **對稱加解密與無明文重加密** | `/v1/transit/encrypt`, `/decrypt`, `/rewrap`（AES-256-GCM96 / ChaCha20） | 解耦 `vault:v1:` 為統一 `kms:v1:` 密文格式 + `AadContext` 強制正規化 | [03-symmetric-encryption.md](../modules/03-symmetric-encryption.md) | M1 |
| **04** | **信封加密與大檔案串流加密** | `/v1/transit/datakey/plaintext/:name`, `/decrypt/:name` | **Caffeine DEK 三維安全快取** + 本地 JDK AES-GCM + **Tink `StreamingAead`** | [04-envelope-and-stream-encryption.md](../modules/04-envelope-and-stream-encryption.md) | M1 / M2 |
| **05** | **非對稱加密、數位簽章與公鑰管理** | `/v1/transit/sign`, `/verify`, `GET /keys/:name`（Ed25519 / ECDSA / RSA） | **Caffeine 本地公鑰快取高速驗章** + Bouncy Castle PEM/JWKS 支援 | [05-asymmetric-crypto.md](../modules/05-asymmetric-crypto.md) | M2 |
| **06** | **訊息驗證碼與安全隨機數** | `/v1/transit/hmac`, `/verify`, `/random/:bytes` | `CryptoPort` 統一介面 + `SecretBytes` 防洩漏 + `MessageDigest.isEqual` | [06-mac-and-random.md](../modules/06-mac-and-random.md) | M2 |
| **07** | **多保護等級與跨後端遷移** | 作為主力引擎（`providerId="openbao"`）並支援 HSM Auto-Unseal | `CryptoRouter` 雙讀單寫（並存 `InMemoryTest` / `GCP` / `PKCS#11` / `Remote`）+ Resilience4j 重試 | [07-multi-backend-protection.md](../modules/07-multi-backend-protection.md) | M1 / M3 |
| **08** | **操作稽核與防竄改追蹤** | OpenBao Server 端 Audit Device（File / Syslog / Fail-Closed） | 補齊「本地快取命中」之應用層稽核（Jackson 3 JSONL + Hash Chain + Micrometer） | [08-security-audit.md](../modules/08-security-audit.md) | M1 |

---

## 3. 跨功能共用規範（Shared Conventions）

以下屬於跨越多個業務功能的基礎約定，統一依循 [kms-module-architecture.md](./kms-module-architecture.md) 與 [tech-stack-java-springboot4-openbao.md](../specs/tech-stack-java-springboot4-openbao.md) 實作：

* **識別與安全型別**：`KeyRef`（相容 Google KMS 路徑與 OpenBao Key Name 雙向映射）、`SecretBytes`（`AutoCloseable`、`zeroize()`、`[REDACTED]`）、`AadContext`、`KmsError`。
* **標準密文封包格式**：`kms:v1:...`（避免宿主資料庫直接寫死 `vault:v1:...` 而被單一後端綁死）。
* **Spring Boot 4.1.0 自動裝配**：透過 `kms-spring-boot-starter` 與 `application.yml` 一鍵組裝 OpenBao 連線、Caffeine 快取、Resilience4j 與 AuditHook；單元測試可無痛切換至 `InMemorySoftwareEngine`。

---

## 4. 依業務價值分階段交付路線（OpenBao 路線）

1. **Milestone 1（核心可用 SDK + OpenBao 整合 — 滿足 80% 業務需求）**
   * `kms-core`：共用契約、`kms:v1:` Codec、4 組 Inbound Ports、`EnvelopeService`（含 Caffeine DEK 三維快取）、`InMemorySoftwareEngine`（免容器單元測試用）。
   * `kms-provider-openbao`（`spring-vault-core`）：打通 **01 保險箱解封**、**02 建鑰／輪換／停用／清除**、**03 對稱加解密與 Rewrap**、**04 DataKey 信封加密**。
   * `kms-spring-boot-starter`：Spring Boot 4.1.0 AutoConfiguration + **08 應用層稽核（Jackson 3 JSONL）** + Resilience4j 重試逾時。
   * `kms-conformance-tests`：以 **Testcontainers（`openbao/openbao`）** 跑通端對端合規驗證。
2. **Milestone 2（完整密碼學能力強化）**
   * **04** 補上 **Google Tink `StreamingAead`** 大檔案分塊串流加解密。
   * **05** OpenBao 非對稱簽章（Ed25519 / ECDSA / RSA-PSS）、本地公鑰快取驗章與 RSA-OAEP。
   * **06** OpenBao Transit HMAC 與安全隨機數產生。
   * **08** 補上 JSONL Hash Chain 驗證工具與 Micrometer 觀測指標。
3. **Milestone 3（BYOK、多後端與微服務化擴充）**
   * **02** OpenBao BYOK 外部金鑰包裹匯入（`/transit/keys/:name/import`）。
   * **07** 擴充 `kms-provider-gcp`、`kms-provider-pkcs11`（SoftHSM / 實體 HSM）與 `kms-provider-remote`（對接未來補上 Domain Layer 升級而成的獨立 `kms-service` 微服務）。
