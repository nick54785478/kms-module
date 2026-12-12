# Java + Spring Boot 4.1.0 + OpenBao 技術選型與實作指南

> **架構總覽**：[kms-module-architecture.md](../architecture/kms-module-architecture.md)  
> **業務功能總覽**：[module-breakdown.md](../architecture/module-breakdown.md)  
> **選型結論**：以 **OpenBao（MPL-2.0，Transit Secrets Engine + Sys API）** 作為主力底層 KMS 引擎，搭配 **Java（JDK 21 / 25 LTS）+ Spring Boot 4.1.0（Spring Framework 7）** 實作 `kms-module`，並保留純記憶體軟體引擎供單元測試與零依賴本機開發使用。

---

## 1. 為什麼選擇 OpenBao + `kms-module` 組合？

| 層面 | OpenBao Server（底層安全引擎） | `kms-module`（Java / Spring Boot 4.1.0 基礎設施延伸） |
| :--- | :--- | :--- |
| **核心分工** | 根金鑰保險箱、Shamir 解封/Rekey、金鑰安全儲存、版本輪換、HSM Auto-Unseal、Server 端稽核 | 統一 Google KMS 風格 Port/DTO、解耦 `vault:v1:` 密文格式、**DEK 三維本地快取**、**大檔案串流分塊加密**、**本地公鑰快取驗章**、多後端遷移路由、Spring Boot Starter 自動裝配 |
| **省去的維運風險** | 不用在 Java 自行維護資料庫金鑰加密儲存、SQLite/PG 併發鎖與 Shamir 狀態機 | 宿主業務系統**不被 OpenBao API 鎖死**，未來可隨時切換至 GCP KMS、HSM 或獨立 `kms-service` 微服務 |
| **授權優勢** | **MPL-2.0**（Linux Foundation 託管，純開源，無 HashiCorp BSL 1.1 商用限制） | 所有選定 Java 依賴均為 Apache-2.0 / MIT / BSD |

---

## 2. 技術底座與套件清單

### 2.1 執行環境與框架基準
* **JDK**：Java 21 LTS（最低 Java 17，推薦 **Java 25 LTS**，支援 Virtual Threads、`record`、`sealed interface`）。
* **框架**：**Spring Boot 4.1.0 / Spring Framework 7**（Jakarta EE 11、JSpecify `@NullMarked` / `@Nullable`、**Jackson 3** `tools.jackson.*`）。

### 2.2 核心開源套件清單

| 類別 | Maven Coordinates | 授權 | 用途說明 |
| :--- | :--- | :--- | :--- |
| **OpenBao 客戶端** | `org.springframework.vault:spring-vault-core` | Apache-2.0 | 透過 `VaultTransitOperations` 與 `VaultSysOperations` 對接 OpenBao `/v1/transit/*` 與 `/v1/sys/*`（相容 Vault API），支援 Token / AppRole / Kubernetes / mTLS 認證 |
| **DEK / 公鑰安全快取** | `com.github.ben-manes.caffeine:caffeine` | Apache-2.0 | 搭配 `RemovalListener` 在過期、LRU 驅逐、失效時自動呼叫 `SecretBytes.zeroize()`，並外包三維上限（TTL / MaxMessages / MaxBytes） |
| **大檔案串流加密** | `com.google.crypto.tink:tink` | Apache-2.0 | 使用 `StreamingAead`（`AesGcmHkdfStreaming`）實作 Chunked AEAD，避開手寫串流分塊邊界漏洞 |
| **本地對稱／非對稱／MAC** | **JDK 原生 JCA**（`javax.crypto.Cipher` / `Mac` / `Signature` / `MessageDigest.isEqual`） | JDK 內建 | 負責本地 DEK AEAD 加密、本地公鑰快取驗章，以及單元測試用 `InMemorySoftwareEngine` |
| **PEM / BYOK 工具** | `org.bouncycastle:bcpkix-jdk18on` + `bcprov-jdk18on` | MIT | 公鑰 PEM/DER 解析、BYOK 匯入 Wrapping（RSA-OAEP + AES Key Wrap / RFC 5649） |
| **容錯重試與逾時** | `io.github.resilience4j:resilience4j-retry` + `resilience4j-timelimiter` | Apache-2.0 | 僅針對 `ENGINE_UNAVAILABLE` 執行指數退避重試與呼叫逾時保護 |
| **JSON 序列化** | **Jackson 3**（`tools.jackson.databind.json.JsonMapper`） | Apache-2.0 | 稽核事件 JSONL 序列化（搭配字母排序輸出穩定 Hash Chain） |
| **觀測與指標** | `io.micrometer:micrometer-core` | Apache-2.0 | 暴露加解密延遲、DEK 快取命中率、OpenBao 錯誤率指標 |
| **測試與合規套件** | JUnit + AssertJ + `org.testcontainers:testcontainers`（搭配 `openbao/openbao` 容器） | Apache-2.0 | 單元測試用 InMemory 引擎；整合／合規測試直接起真實 OpenBao 容器驗證 |

---

## 3. OpenBao API 與 `kms-module` 能力對照表

| 業務功能模組 | OpenBao API 端點 | `spring-vault-core` / HTTP 對應 | `kms-module` 額外補強 |
| :--- | :--- | :--- | :--- |
| **01. 保險箱與解封** | `POST /v1/sys/init`, `/sys/unseal`, `/sys/seal`, `/sys/rekey/init`, `GET /v1/sys/seal-status` | `VaultSysOperations` + `VaultOperations` | 封裝為 `BarrierPort`；`seal()` 聯動清空 Caffeine DEK 快取 |
| **02. 金鑰生命週期** | `POST /v1/transit/keys/:name`, `/rotate`, `/config`, `/import`, `DELETE /v1/transit/keys/:name` | `VaultTransitOperations` + Transit REST | 轉換 `KeyRef` 至 OpenBao Key Name；版本狀態變更時失效快取 |
| **03. 對稱加解密與 Rewrap** | `POST /v1/transit/encrypt/:name`, `/decrypt/:name`, `/rewrap/:name` | `VaultTransitOperations.encrypt/decrypt/rewrap` | 將 `vault:v1:...` 轉封裝為統一 `kms:v1:...` 並綁定正規化 `AadContext` |
| **04. 信封與串流加密** | `POST /v1/transit/datakey/plaintext/:name`, `POST /v1/transit/decrypt/:name` | Transit DataKey REST + `decrypt` | **Caffeine DEK 三維安全快取** + **JDK AES-GCM** + **Tink `StreamingAead`** |
| **05. 非對稱與公鑰** | `POST /v1/transit/sign/:name`, `/verify/:name`, `GET /v1/transit/keys/:name` | `VaultTransitOperations.sign/verify` + Key Read | **Caffeine 公鑰本地快取**，驗章直接在 JVM 本地完成 |
| **06. MAC 與安全亂數** | `POST /v1/transit/hmac/:name`, `/verify/:name`, `POST /v1/transit/random/:bytes` | `VaultTransitOperations.getHmac` + Random REST | 統一封裝 `SecretBytes` 與常數時間比對保護 |
| **07. 多後端遷移** | 作為 `providerId = "openbao"` 引擎註冊進 `CryptoRouter` | `OpenBaoCryptoEngineAdapter` | 支援與 `software` / `gcp-kms` / `remote` 並存並透過 `rewrap` 跨引擎遷移 |
| **08. 操作稽核** | OpenBao Server 端 Audit Device（File / Syslog / Socket） | Server 端設定 + Java 端 `AuditHookPort` | 補齊「命中本地 DEK / 公鑰快取（未打到 OpenBao）」時的應用層稽核紀錄 |

> **路徑映射規則（`KeyRef` → OpenBao Transit Key Name）**：  
> OpenBao Transit 的金鑰名稱不允許 `/` 字元。`OpenBaoCryptoEngineAdapter` 內建確定性命名映射（例如將 `projects/core/locations/global/keyRings/pii/cryptoKeys/user` 編碼為 `projects__core__locations__global__keyRings__pii__cryptoKeys__user` 或搭配 OpenBao Mount Path / Namespace 映射），確保與 Google KMS 風格路徑 100% 雙向相容。

---

## 4. 建議多模組專案結構（Maven / Gradle）

```text
kms-module/
├── kms-core/                       # 純 Java（零 Spring 依賴）：application/ (Ports, DTO, Services) + EnvelopeCodec + Caffeine Cache + InMemoryTestEngine
├── kms-provider-openbao/           # [主力引擎] 基於 spring-vault-core 實作 OpenBaoCryptoEngine & OpenBaoBarrierProvider
├── kms-provider-gcp/               # [未來選配] Google Cloud KMS Adapter
├── kms-provider-pkcs11/            # [未來選配] SoftHSM / 實體 HSM Adapter
├── kms-provider-remote/            # [未來選配] 升級獨立 kms-service 微服務後之遠端呼叫 Adapter
├── kms-spring-boot-starter/        # Spring Boot 4.1.0 AutoConfiguration + @ConfigurationProperties + Micrometer
└── kms-conformance-tests/          # 統一合規測試套件（含 Testcontainers OpenBao 整合測試）
```

---

## 5. Spring Boot 4.1.0 宿主系統組態範例（`application.yml`）

```yaml
kms:
  primary-provider: openbao
  audit:
    fail-closed: false
    jsonl-path: ./logs/kms-audit.jsonl
    hash-chain-enabled: true
  envelope:
    dek-cache:
      enabled: true
      ttl: 5m
      max-messages: 1000
      max-bytes: 67108864 # 64 MiB
  resilience:
    timeout: 5s
    max-attempts: 3
    backoff-initial: 50ms
  openbao:
    uri: https://openbao.internal:8200
    transit-mount: transit
    namespace: "" # 選填
    auth:
      method: approle # token | approle | kubernetes | cert (mTLS)
      role-id: ${OPENBAO_ROLE_ID:}
      secret-id: ${OPENBAO_SECRET_ID:}
```
