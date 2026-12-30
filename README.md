# KMS — 企業級金鑰管理服務模組

![Java](https://img.shields.io/badge/Java-21-orange)
![Spring Boot](https://img.shields.io/badge/Spring%20Boot-4.1.0-brightgreen)
![KMS Engine](https://img.shields.io/badge/KMS%20Engine-OpenBao%202.6.6%20%2F%20In--Memory-blue)
![Crypto](https://img.shields.io/badge/Crypto-JCA%20%2F%20Google%20Tink%201.16-red)
![Architecture](https://img.shields.io/badge/Architecture-Hexagonal%20%2F%20CQRS-purple)
![Database](https://img.shields.io/badge/Database-MySQL%208%20%2F%20JPA-teal)
![API Docs](https://img.shields.io/badge/API%20Docs-SpringDoc%20OpenAPI%203-blue)
![Tests](https://img.shields.io/badge/Tests-75%20%2F%2075%20Passing-brightgreen)

基於 **六角形架構（Hexagonal Architecture / Ports & Adapters）** 實作的企業級 **Key Management Service（KMS）** 服務與基礎設施模組。以開源 **OpenBao 2.6.6**（Transit Secrets Engine + Sys API）為核心密碼學引擎，搭配 **Google Tink** 串流加密、**Caffeine** 自動清零安全快取、**MySQL + Spring Data JPA** 持久化與 **SHA-256 防竄改稽核雜湊鏈**，開箱提供 **01～08 完整 OpenAPI（Swagger UI）REST API**。

> **定位**：可獨立啟動運行（內建 Swagger UI 與 MySQL JPA 持久化），亦保留純淨六角形核心以便未來掛載外部 `Domain Layer` 擴充。

---

## 技術棧、框架與中間件一覽

| 類別 | 技術／元件 | 版本 | 在本專案中的職責 |
| :--- | :--- | :---: | :--- |
| **語言與建置** | **Java（JDK LTS）＋ Maven** | `Java 21` | `record` 純資料載體、JDK 21 Virtual Threads 逾時護欄、標準跨 IDE Maven 專案（零 Lombok） |
| **核心框架** | **Spring Boot** | `4.1.0` | AutoConfiguration 條件式裝配、WebMVC REST API、組態管理（`kms.*`） |
| **加密中間件（主力）** | **OpenBao**（Docker） | `2.6.6` | 主力底層 KMS 引擎（Sys Barrier 封存／解封、Transit 加解密、簽章、HMAC、BYOK、Raft 儲存） |
| **關聯式資料庫** | **MySQL**（Docker） | `8.0+` | 透過 `mysql-connector-j` 持久化非機密金鑰目錄（`kms_key_catalog`）與防竄改稽核雜湊鏈（`kms_audit_log`） |
| **OpenBao 客戶端** | **Spring Vault Core** | `4.1.0` | 封裝 OpenBao `/v1/sys/*` 與 `/v1/transit/*` HTTP 介接與連線逾時控制 |
| **持久化框架** | **Spring Data JPA（Hibernate ORM 7）** | Spring Boot BOM | `KeyCatalogEntity`、`AuditLogEntity` 存取與 HikariCP 連線池管理（支援開關切換） |
| **密碼學與串流加密** | **JDK JCA ＋ Google Tink** | `Tink 1.16.0` | 本地 AES-256-GCM 信封加密、RFC 5649 AES-KWP BYOK 包裹、Ed25519／ECDSA／RSA 本地驗章、Tink `AesGcmHkdfStreaming` 大檔分塊串流加密 |
| **本地安全快取** | **Caffeine** | Spring Boot BOM | DEK 三維安全快取（TTL / 筆數 / 位元組上限）與公鑰快取，搭配 `RemovalListener` 驅逐與關機自動記憶體清零 |
| **序列化與雜湊鏈** | **Jackson 3（`tools.jackson`）** | Spring Boot BOM | 字母排序確定性 JSON 序列化，支援模組 08 SHA-256 防竄改雜湊鏈與 JSONL 離線驗證 |
| **API 文件與測試介面** | **SpringDoc OpenAPI 3（Swagger UI）** | `3.2.1` | 自動產出 01～08 全部 REST API 互動式測試介面（`/swagger-ui.html`） |
| **自動化測試** | **JUnit 5 ＋ AssertJ ＋ MockMvc ＋ H2** | Spring Boot BOM | 涵蓋 01～08 全部 UseCase BDD 測試、多後端合規測試、H2 JPA 整合測試與選配 OpenBao 實機端對端測試 |

---

## 架構總覽

```mermaid
flowchart LR
    Client["業務系統 / Swagger UI<br/>http://localhost:8080/swagger-ui.html"] --> Pres["Presentation Layer<br/>8 組 REST Controllers (01~08)"]
    Pres --> App["Application Layer (100% Pure Java)<br/>Inbound UseCases · Commands/Queries · Outbound Ports"]

    App --> Router["Multi-Backend Router (07)<br/>雙讀單寫 · 虛擬執行緒逾時＋退避重試"]
    App --> Cache["ZeroizingCaffeineCache<br/>DEK 三維快取 · 公鑰快取 · 封存/關機自動清零"]
    App --> Audit["SHA-256 Hash-Chain Audit (08)<br/>涵蓋本地快取命中 · 即時防竄改驗證"]

    Router --> OB["OpenBao 2.6.6 (Port :8200)<br/>Sys Barrier + Transit Engine"]
    Router --> Mem["In-Memory Engine<br/>零依賴測試／副後端演練"]
    App --> DB["MySQL 8 (Spring Data JPA)<br/>kms_key_catalog · kms_audit_log"]
    Audit --> DB
```

* **純淨應用層**：`com.kms.module.application` 零框架、零 Lombok、零 ORM 依賴，保留未來加上外部 `Domain Layer` 擴充或作為共用模組引入的架構彈性（架構規範見 [.agents/AGENTS.md](./.agents/AGENTS.md)）。
* **消除廠商鎖定**：對外密文統一封裝為自描述 `kms:v1:<Base64Url>`（含 `providerId`、`keyRef`、`keyVersion` 與強制正規化 AAD），不暴露底層 `vault:v1:`。

---

## 01～08 業務功能模組一覽

| 模組 | 業務能力 | 主要 REST API 前綴 | 設計規格 | Swagger 測試手冊 |
| :---: | :--- | :--- | :---: | :---: |
| **01** | **金鑰保險箱與解封管理**（初始化、Shamir 解封、緊急封存、Rekey） | `/api/v1/kms/barrier/*` | [設計](./doc/design/modules/01-vault-seal.md) | [測試](./doc/testing/01-vault-seal-test-scenarios.md) |
| **02** | **業務金鑰生命週期與 BYOK**（建鑰、輪換、版本門檻、刪除鎖、裁剪、清除、RFC 5649 匯入） | `/api/v1/kms/keys/*` | [設計](./doc/design/modules/02-key-lifecycle.md) | [測試](./doc/testing/02-key-lifecycle-test-scenarios.md) |
| **03** | **對稱加解密與無明文重加密**（AES-256-GCM / ChaCha20、AAD 綁定、Rewrap） | `/api/v1/kms/crypto/*` | [設計](./doc/design/modules/03-symmetric-encryption.md) | [測試](./doc/testing/03-symmetric-encryption-test-scenarios.md) |
| **04** | **信封加密與大檔案串流加密**（DEK 三維快取、Google Tink `StreamingAead`） | `/api/v1/kms/envelope/*` | [設計](./doc/design/modules/04-envelope-and-stream-encryption.md) | [測試](./doc/testing/04-envelope-streaming-test-scenarios.md) |
| **05** | **非對稱加密、數位簽章與公鑰管理**（Ed25519 / ECDSA P-256 / RSA-PSS / RSA-OAEP、本地快取驗章） | `/api/v1/kms/asymmetric/*` | [設計](./doc/design/modules/05-asymmetric-crypto.md) | [測試](./doc/testing/05-asymmetric-crypto-test-scenarios.md) |
| **06** | **訊息驗證碼與安全隨機數**（HMAC-SHA256 / SHA512 常數時間比對、高熵隨機數） | `/api/v1/kms/mac/*`, `/random/*` | [設計](./doc/design/modules/06-mac-and-random.md) | [測試](./doc/testing/06-mac-and-random-test-scenarios.md) |
| **07** | **多保護等級與跨後端遷移**（雙讀單寫路由、主力切換、跨引擎密文遷移、容錯退避重試） | `/api/v1/kms/routing/*` | [設計](./doc/design/modules/07-multi-backend-protection.md) | [測試](./doc/testing/07-multi-backend-routing-test-scenarios.md) |
| **08** | **操作稽核與防竄改追蹤**（SHA-256 雜湊鏈、JSONL／MySQL 持久化、快取命中率指標） | `/api/v1/kms/audit/*` | [設計](./doc/design/modules/08-security-audit.md) | [測試](./doc/testing/08-security-audit-test-scenarios.md) |

---

## 快速啟動（Quick Start）

### 方式 A：完整實機模式（OpenBao 2.6.6 ＋ MySQL 8，預設）

1. **啟動底層中間件**：
   * OpenBao（Port `8200`）：參考 [docker-compose/kms/docker-compose.yml](./docker-compose/kms/docker-compose.yml)
   * MySQL（Port `3306`）：參考 [docker-compose/mysql/docker-compose.yml](./docker-compose/mysql/docker-compose.yml)
2. **建立本機專用覆寫檔 `src/main/resources/application-local.yml`**（已列入 [.gitignore](./.gitignore)，不會推上 Git）：
   ```yaml
   spring:
     datasource:
       url: jdbc:mysql://localhost:3306/kms_db?createDatabaseIfNotExist=true&useUnicode=true&characterEncoding=utf8&serverTimezone=UTC
       username: root
       password: "<你的 MySQL 密碼>"
   kms:
     openbao:
       uri: http://localhost:8200
       token: "<你的 OpenBao root_token>"
   ```
3. **啟動服務並開啟 Swagger UI**：
   於任何 IDE 直接執行 [Application.java](./src/main/java/com/kms/module/Application.java)（或 `mvn spring-boot:run`），開啟：
   * **Swagger UI**：`http://localhost:8080/swagger-ui.html`（詳見 [OpenBao 介接操作指南](./doc/maintenance/openbao-integration-guide.md)）

### 方式 B：零依賴記憶體模式（免 OpenBao、免 MySQL）

適合快速功能體驗或離線測試，啟動參數加上：
```bash
--kms.provider=in-memory --kms.persistence.jpa.enabled=false --spring.autoconfigure.exclude=org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration,org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration,org.springframework.boot.data.jpa.autoconfigure.DataJpaRepositoriesAutoConfiguration
```

### 執行測試
```powershell
# 執行全套單元、整合、合規與 H2 JPA 測試（離線自動略過實機 OpenBao 測試）
mvn clean test

# 執行真實 OpenBao 2.6.6 端對端實機整合測試
$env:KMS_OPENBAO_LIVE_TEST = "true"
$env:KMS_OPENBAO_TOKEN = "<你的 OpenBao root_token>"
mvn test -Dtest=OpenBaoLiveIntegrationTest
```

---

## 文件索引（Document Index）

### 1. 架構與藍圖（`doc/design/architecture/`）
* [kms-module-architecture.md](./doc/design/architecture/kms-module-architecture.md) — 六角形架構分層、Port 契約、DTO 設計與密文封裝總覽
* [ports-catalog.md](./doc/design/architecture/ports-catalog.md) — 全系統 **52 個 Port**（35 Inbound UseCases ＋ 17 Outbound Ports）獨立總表
* [port-to-adapter-traceability.md](./doc/design/architecture/port-to-adapter-traceability.md) — 各模組 **Outbound Port ➔ Adapter ➔ 技術實作物件** 全鏈路追蹤圖與對照表
* [module-breakdown.md](./doc/design/architecture/module-breakdown.md) — 01～08 業務功能模組切分與里程碑總覽
* [module-relationships.md](./doc/design/architecture/module-relationships.md) — 01 保險箱 vs 02 業務金鑰 vs 03～06 加解密關聯白話全景

### 2. 技術規格與擴充設計（`doc/design/specs/`）
* [open-bao.md](./doc/design/specs/open-bao.md) — OpenBao 核心定位、2.x 演進特性、應用場景、部署提醒與雙層加密機制概覽
* [cryptographic-algorithms.md](./doc/design/specs/cryptographic-algorithms.md) — 全系統加密演算法盤點、選型理由、禁止清單與 01～08 模組對照規格
* [tech-stack-java-springboot4-openbao.md](./doc/design/specs/tech-stack-java-springboot4-openbao.md) — Java 21 + Spring Boot 4.1.0 + OpenBao 技術選型與元件評估
* [persistence-entity-design.md](./doc/design/specs/persistence-entity-design.md) — JPA 持久化資料表設計（`kms_key_catalog`、`kms_audit_log`）
* [saas-multi-tenancy-design.md](./doc/design/specs/saas-multi-tenancy-design.md) — SaaS 多租戶擴充架構（OpenBao Namespaces `X-Vault-Namespace`＋五大安全護欄）

### 3. 維運與操作手冊（`doc/maintenance/`）
* [openbao-integration-guide.md](./doc/maintenance/openbao-integration-guide.md) — OpenBao 2.6.6 中間件部署拓撲、Token 注入與實機測試指南
* [key-rotation-workflow.md](./doc/maintenance/key-rotation-workflow.md) — 金鑰替換與輪換 SOP（4 大情境 API 呼叫順序、時序圖與回滾護欄）

### 4. OpenAPI 測試手冊與範本（`doc/testing/`）
* 模組 01～08 Swagger UI 測試手冊：[01](./doc/testing/01-vault-seal-test-scenarios.md) ｜ [02](./doc/testing/02-key-lifecycle-test-scenarios.md) ｜ [03](./doc/testing/03-symmetric-encryption-test-scenarios.md) ｜ [04](./doc/testing/04-envelope-streaming-test-scenarios.md) ｜ [05](./doc/testing/05-asymmetric-crypto-test-scenarios.md) ｜ [06](./doc/testing/06-mac-and-random-test-scenarios.md) ｜ [07](./doc/testing/07-multi-backend-routing-test-scenarios.md) ｜ [08](./doc/testing/08-security-audit-test-scenarios.md)
* SaaS 多租戶測試計畫：[saas-multi-tenancy-test-scenarios.md](./doc/testing/saas-multi-tenancy-test-scenarios.md)
* 模組 04 串流分塊加密測試範本檔：[report.txt](./doc/testing/templates/report.txt)

---

## 安全設計護欄

* **記憶體清零**：所有明文、DEK、BYOK 材料皆封裝為 `SecretBytes`（實作 `AutoCloseable`）並於 `finally` 強制覆寫歸零；本地快取於金鑰輪換、保險箱封存（`seal`）、切換主力後端或 JVM 關閉時同步清零驅逐。
* **雙重防誤刪**：金鑰版本門檻（`PUT /keys/version-policy`）與高風險刪除保護（`PUT /keys/deletion-protection`）拆分為獨立端點便於 RBAC 權限隔離；清除金鑰須同時解鎖 `deletionAllowed=true` 與 `confirmPurge=true`。
* **機密零上版控**：[.gitignore](./.gitignore) 預設排除 `application-local.yml`、`vault-cluster-*.json`、`*unseal*.json`、`*.key`、`*.pem`、`.env` 與 `docker-compose/mysql/data/`。
