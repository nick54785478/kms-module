# KMS Module 架構與 Port 設計文件

> **文件定位**：本文件定義 `kms-module` 的邊界定位、分層架構、Inbound / Outbound Ports、DTO 與技術契約、OpenBao 主力引擎整合與演進模式。  
> **技術基準**：**Java（JDK 21 / 25 LTS）+ Spring Boot 4.1.0（Spring Framework 7）+ OpenBao（MPL-2.0，Transit Secrets Engine + Sys API）**（詳見 [tech-stack-java-springboot4-openbao.md](../specs/tech-stack-java-springboot4-openbao.md)）。  
> **核心定位**：本模組是**六角形架構中 Infrastructure 層的延伸模組**，內部保留 **`application`（Port、DTO、技術流程編排）** 與 **`infrastructure`（OpenBao 與各式 Adapters、Spring Boot Starter 組裝）**，**刻意不包含 `domain` 層（無業務聚合與領域規則）**。  
> * **短期／輕量用法**：直接作為 **SDK / Spring Boot Starter** 引入任意宿主系統的 Infrastructure 層使用。  
> * **長期／平台化升級**：在其外部加入專屬的 **`domain` 層（與外部 Transport Adapter）**，即可無痛升級為獨立的 **KMS 微服務**。

---

## 1. 邊界定位：模組內（Application + Infrastructure）vs. OpenBao vs. 外部 Domain

| 歸屬 | OpenBao Server（主力安全後端） | `kms-module` 內（`application` + `infrastructure`） | 宿主系統 / 未來 KMS 微服務的 `domain` 層 |
| :--- | :--- | :--- | :--- |
| **職責本質** | 根金鑰保險箱、Shamir 解封/Rekey、加密儲存金鑰材料、版本輪換、底層密碼學運算、HSM Auto-Unseal | **統一能力契約與應用側強化**：定義 Inbound/Outbound Ports、DTO、`kms:v1:` 標準密文格式、**DEK 三維安全快取**、**大檔案串流分塊加密**、**本地公鑰快取驗章**、多後端路由、重試容錯與應用層稽核 | **業務規則與治理模型**：多租戶/專案歸屬、IAM 階層授權規則、配額與計費、人工審批、自動輪換週期與冷靜期天數政策 |
| **資料結構** | OpenBao Transit Keys & Sys State | **DTO 與技術值結構**（`KeyRef`、`KeySpec`、`SecretBytes`、`AadContext`、`CipherEnvelope`、`KmsError`） | **領域實體與聚合根**（`Tenant`、`Project`、`KeyRing` 聚合、`PolicyBinding`、領域事件） |
| **部署角色** | 獨立運行之高安全金鑰保管進程 | 引入宿主 JVM 之 Java SDK / Spring Boot 4.1.0 Starter | 宿主業務系統或未來獨立 `kms-service` 微服務 |

---

## 2. 整體架構與演進模式

### 2.1 `kms-module` 內部結構（`application` + `infrastructure`，無 `domain`）

```mermaid
flowchart TB
    subgraph External["外部呼叫者 (宿主 Spring Boot 系統，或未來獨立 KMS 微服務之 Domain / Transport 層)"]
        Host["Host Service / Future KMS Microservice"]
    end

    subgraph KmsModule["kms-module (Java / Spring Boot 4.1.0 — Application + Infrastructure，無 Domain)"]
        subgraph AppLayer["Application Layer (ports + dto + services)"]
            subgraph InPorts["Inbound Ports (application/ports/in)"]
                P1["CryptoPort (對稱/非對稱/MAC/DataKey/亂數)"]
                P2["EnvelopePort (高階防呆信封與串流加解密)"]
                P3["KeyMaterialPort (金鑰生命週期與 BYOK 匯入)"]
                P4["BarrierPort (保險箱初始化與 Seal/Unseal/Rekey)"]
            end

            subgraph DTOs["DTOs & Contracts (application/dto)"]
                T1["Request/Response DTOs, KeyRef, KeySpec, SecretBytes, AadContext, CipherEnvelope (kms:v1), KmsError"]
            end

            subgraph Services["Application Services (application/services)"]
                E1["CryptoService (多後端路由 / 本地公鑰驗章 / Rewrap)"]
                E2["EnvelopeService (信封流程 / DEK 三維快取 / Tink 串流)"]
                E3["KeyMaterialService (版本管理與快取失效聯動)"]
                E4["BarrierService (解封控制與 Seal 聯動清零)"]
                E5["EnvelopeCodec & Resilience/Audit Interceptors"]
            end

            subgraph OutPorts["Outbound Ports (application/ports/out)"]
                S1["CryptoEnginePort (OpenBao / InMemoryTest / GCP / HSM / Remote)"]
                S2["BarrierProviderPort (OpenBao Sys / InMemoryTest)"]
                S3["CachePort & ClockPort (DEK·公鑰安全快取 / 時間來源)"]
                S4["AuditHookPort (應用層技術事件回調鉤子)"]
            end
        end

        subgraph InfraLayer["Infrastructure Layer (adapters + starter)"]
            D1["OpenBaoCryptoEngine & OpenBaoBarrierProvider (spring-vault-core)"]
            D2["InMemorySoftwareEngine (單元測試與無 OpenBao 本機開發替身)"]
            D3["CaffeineZeroizingCache / TinkStreaming / JsonlAuditHook (Jackson 3)"]
            D4["kms-spring-boot-starter (Spring Boot 4.1.0 AutoConfiguration)"]
        end
    end

    subgraph OpenBao["OpenBao Server (MPL-2.0)"]
        OB1["Sys API (Init / Shamir Unseal / Seal / Rekey)"]
        OB2["Transit Secrets Engine (AES-GCM / ChaCha20 / Ed25519 / ECDSA / RSA / HMAC / Random)"]
        OB3["Storage & Server Audit Device (File / Raft / HSM Auto-Unseal)"]
    end

    Host --> InPorts
    InPorts --> Services
    Services --- DTOs
    Services --> OutPorts
    OutPorts -.實作.-> InfraLayer
    D1 -->|"HTTPS / mTLS"| OpenBao
```

### 2.2 兩種使用與演進模式

#### 模式 A：作為 Spring Boot 4.1.0 Starter / SDK 引入宿主系統（現在）
```text
[ 宿主系統 (Spring Boot 4.1.0，例如 Order / Auth Service) ]
  ├── Domain Layer        (業務邏輯，完全不認識 OpenBao 或具體 KMS 細節)
  ├── Application Layer   (注入 EnvelopePort / CryptoPort 並使用標準 DTO)
  └── Infrastructure Layer
        └── 引入 kms-spring-boot-starter + kms-provider-openbao ──▶ OpenBao Server
            (單元測試時一行切換為 InMemorySoftwareEngine，免起容器即可跑完所有測試)
```

#### 模式 B：補上 Domain Layer 升級為獨立 KMS 微服務（未來）
```text
[ 獨立 KMS 微服務 (kms-service, Spring Boot 4.1.0) ]
  ├── Interfaces / Transport (gRPC / REST API、mTLS、Admin Console)
  ├── Domain Layer           (補上 Tenant/Project/KeyRing 聚合、階層 IAM、自動輪換與冷靜期政策)
  └── Application & Infrastructure
        └── 直接沿用 kms-module ──▶ OpenBao Cluster (支援 HSM Auto-Unseal)
```

> **無縫升級關鍵**：
> * `kms-module` 本身**不需要重構**，也不必自行維護複雜的金鑰資料庫加密儲存。
> * 未來升級為獨立 `kms-service` 時，既有宿主系統只需把設定從 `kms.primary-provider=openbao` 切換成 `remote`（`RemoteKmsEngine`），**業務端程式碼零修改**。

---

## 3. Application Layer：DTO 與共用技術契約（`application/dto/`）

### 3.1 `KeyRef`（技術金鑰識別符）
* 相容 Google Cloud KMS 風格完整路徑與簡化路徑：
  * 完整格式：`projects/{p}/locations/{l}/keyRings/{kr}/cryptoKeys/{k}[/cryptoKeyVersions/{v}]`
  * 簡化格式：`keys/{k}[/versions/{v}]`
* 強制白名單字元 `[a-zA-Z0-9_-]`，杜絕路徑注入；由 `OpenBaoCryptoEngine` 內部負責雙向映射至合法的 OpenBao Transit Key Name。

### 3.2 `SecretBytes`（敏感位元組安全容器）
* 所有明文資料、DEK、匯入材料與解封分片皆透過 `SecretBytes`（實作 `AutoCloseable`）封裝，禁止用普通 `String`。
* `zeroize()` 主動將底層 `byte[]` 填滿 `0x00`；`toString()` 與 Jackson 3 序列化永遠輸出 `"[REDACTED]"`。

### 3.3 `KeySpec`、`KeyPurpose` 與 `ProtectionLevel`

| `KeyPurpose` | 允許操作 | 演算法白名單（對齊 OpenBao Transit 與 JDK JCA） |
| :--- | :--- | :--- |
| `ENCRYPT_DECRYPT` | 對稱加解密、DEK 包裹、Rewrap | `AES_256_GCM`（OpenBao `aes256-gcm96`）、`CHACHA20_POLY1305`（`chacha20-poly1305`） |
| `ASYMMETRIC_SIGN` | 非對稱簽章、本地驗章、公鑰匯出 | `ED25519`（`ed25519`）、`EC_P256_SHA256`（`ecdsa-p256`）、`RSA_PSS_2048_SHA256`（`rsa-2048`） |
| `ASYMMETRIC_DECRYPT` | 非對稱解密、公鑰匯出 | `RSA_OAEP_2048_SHA256`（`rsa-2048`） |
| `MAC` | 訊息驗證碼計算與常數時間驗證 | `HMAC_SHA256`、`HMAC_SHA512` |

`ProtectionLevel`：
* `SOFTWARE`：OpenBao 標準軟體 Transit Engine（或測試用 `InMemorySoftwareEngine`）。
* `HSM`：OpenBao HSM Auto-Unseal / 獨立 `Pkcs11HsmEngine`（SoftHSM / 實體 HSM）。
* `EXTERNAL`：代理呼叫其他外部 KMS（如 `GcpKmsEngine` 或未來獨立微服務 `RemoteKmsEngine`）。

### 3.4 `AadContext` 與 `CipherEnvelope`（標準密文封包 — `kms:v1:...`）

> **為何不直接把 OpenBao 的 `vault:v1:...` 存進業務資料庫？**  
> 若業務資料庫直接存 `vault:v1:...`，未來想換雲端 KMS 或更換自建引擎時會被完全鎖死。透過 `kms:v1:...` 封裝 `providerId`、`keyRef`、`keyVersion`、`mode` 與 Bound AAD，即可實現跨引擎雙讀單寫與零停機遷移！

```text
CipherEnvelope (Wire Format v1 -> "kms:v1:<base64url>")
├── formatVersion : uint8              // 固定為 1
├── mode          : DIRECT | ENVELOPE  // 直接加解密或信封加密
├── providerId    : string             // 主力為 "openbao"，可並存 "software" | "gcp-kms" | "pkcs11" | "remote"
├── keyRef        : string             // canonicalKeyPath
├── keyVersion    : uint32             // 實際加密之版本號
├── algorithm     : KeyAlgorithm
├── encryptedDek  : bytes (optional)   // ENVELOPE 模式下存放被 OpenBao/KEK 包裹的 DEK 密文
├── nonce         : bytes              // 12 bytes（DIRECT 交由 OpenBao 時可存於 payload，ENVELOPE 為本地隨機 Nonce）
└── ciphertext    : bytes              // 密文內容（ENVELOPE 含 16-byte AEAD Tag；DIRECT 可存 OpenBao 回傳密文）
```

### 3.5 `KmsError`（標準技術錯誤碼）
統一轉換 OpenBao HTTP 錯誤、網路錯誤與本地驗證錯誤為標準 `KmsErrorCode`：`INVALID_ARGUMENT`、`BARRIER_UNINITIALIZED`、`BARRIER_SEALED`、`KEY_NOT_FOUND`、`KEY_ALREADY_EXISTS`、`KEY_VERSION_UNUSABLE`、`PURPOSE_MISMATCH`、`INTEGRITY_CHECK_FAILED`、`PROVIDER_NOT_FOUND`、`ENGINE_UNAVAILABLE (retryable=true)`、`AUDIT_HOOK_FAILED`。

---

## 4. Application Layer：Inbound & Outbound Ports 總覽

### 4.1 Inbound Ports（`application/ports/in/` — 依 ISP 職責分離）
1. **`BarrierPort`**：`initialize`、`unseal`、`seal`（聯動清快取）、`rekey`、`status`。
2. **`KeyMaterialPort`**：`createKey`、`getKey`、`listKeys`、`createVersion`（輪換）、`importVersion`（BYOK）、`setPrimaryVersion`、`setVersionState`、`purgeVersionMaterial`。
3. **`CryptoPort`**：`encrypt`、`decrypt`、`rewrap`、`generateDataKey`、`decryptDataKey`、`sign`、`verify`、`getPublicKey`、`asymmetricDecrypt`、`macSign`、`macVerify`、`generateRandomBytes`。
4. **`EnvelopePort`**：`seal`、`open`（內建 DEK 三維快取）、`sealStream`、`openStream`（Tink `StreamingAead` 分塊串流）。

### 4.2 Outbound Ports（`application/ports/out/` — 精簡為 4 組核心依賴）

> 採用 OpenBao 為主力引擎後，**OpenBao 本身即負責安全儲存金鑰材料與保險箱狀態**，因此核心模組不再強制依賴資料庫表（`KeyPersistencePort` 降級為僅自建獨立軟體引擎才需要的選配擴充），整體維護複雜度大幅下降！

1. **`CryptoEnginePort`**：主力實作為 `OpenBaoCryptoEngine`（`spring-vault-core`）；測試實作為 `InMemorySoftwareEngine`；未來可插拔 `Pkcs11HsmEngine`、`GcpKmsEngine`、`RemoteKmsEngine`。
2. **`BarrierProviderPort`**：主力實作為 `OpenBaoBarrierProvider`（封裝 OpenBao `/v1/sys/*`）；測試實作為 `InMemoryBarrierProvider`。
3. **`CachePort` & `ClockPort`**：主力實作為 `CaffeineZeroizingCache`（驅逐／過期自動 `zeroize()`）與 `SystemClock`。
4. **`AuditHookPort`**：主力實作為 `JsonlAuditHook`（Jackson 3 + Hash Chain）或宿主自訂 SIEM/Kafka Adapter，搭配 OpenBao Server 端 Audit Device 形成**雙層稽核**。

---

## 5. 業務功能模組索引

詳細的功能場景、OpenBao API 映射、DTO 契約與驗收情境，請參閱 [module-breakdown.md](./module-breakdown.md) 與 `doc/design/modules/` 下的 8 份業務功能設計文件。
