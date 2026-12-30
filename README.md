# KMS — 企業級金鑰管理服務模組

![Java](https://img.shields.io/badge/Java-21-orange)
![Spring Boot](https://img.shields.io/badge/Spring%20Boot-4.1.0-brightgreen)
![KMS Engine](https://img.shields.io/badge/KMS%20Engine-OpenBao%202.6.6%20%2F%20In--Memory-blue)
![Crypto](https://img.shields.io/badge/Crypto-JCA%20%2F%20Google%20Tink%201.16-red)
![Architecture](https://img.shields.io/badge/Architecture-Hexagonal%20%2F%20CQRS-purple)
![Database](https://img.shields.io/badge/Database-MySQL%208%20%2F%20JPA-teal)
![API Docs](https://img.shields.io/badge/API%20Docs-SpringDoc%20OpenAPI%203-blue)
![Tests](https://img.shields.io/badge/Tests-75%20%2F%2075%20Passing-brightgreen)

**讓企業系統「不必自己保管鑰匙」，也能安全、高速、合規地完成個資加密、數位簽章與稽核追蹤的企業級金鑰管理服務（Key Management Service）。**

> **快速定位**：開箱即用（獨立啟動即附帶 01～08 模組完整 Swagger UI 測試介面與 MySQL 持久化），亦採純淨六角形架構以利未來整合既有後端或擴充為 SaaS 多租戶服務。

---

## 快速導覽：依角色找到你想看的內容

| 你的角色 | 建議先看這裡 | 關鍵延伸文件 |
| :--- | :--- | :--- |
| **產品 / 主管 / 非技術人員** | 往下看 **[非技術人員專區](#非技術人員專區白話看懂-kms-與商業價值)**（3 分鐘掌握價值與 8 大能力） | [模組關係白話全景](./doc/design/architecture/module-relationships.md) ｜ [技術知識庫（8 篇入門）](#6-技術知識庫docknowledge) |
| **後端工程師 / 架構師** | 跳至 **[技術人員專區](#技術人員專區架構技術棧與快速啟動)**（架構圖、技術棧、快速啟動） | [六角形架構總覽](./doc/design/architecture/kms-module-architecture.md) ｜ [三大加密模式規格](./doc/design/specs/encryption-modes-comparison.md) ｜ [52 個 Port 總表](./doc/design/architecture/ports-catalog.md) |
| **資安 / 稽核 / 維運（SRE）** | 跳至 **[安全設計護欄](#安全設計護欄)** 與 **[維運手冊](#4-維運與操作手冊docmaintenance)** | [金鑰輪換 SOP](./doc/maintenance/key-rotation-workflow.md) ｜ [稽核 EDA 設計](./doc/design/specs/audit-eda-design.md) ｜ [OpenBao 介接指南](./doc/maintenance/openbao-integration-guide.md) |
| **QA / 測試人員** | 跳至 **[8 大能力一覽](#8-大核心能力一覽白話場景--規格與測試入口)** 與 **[執行測試](#執行測試)** | [01～08 Swagger 測試手冊](#5-openapi-測試手冊與範本doctesting) ｜ [多租戶測試計畫](./doc/testing/saas-multi-tenancy-test-scenarios.md) |

---

# 非技術人員專區：白話看懂 KMS 與商業價值

## 一分鐘看懂：什麼是 KMS？

想像一家銀行的**「高規格金庫 ＋ 自動蓋章機 ＋ 防竄改監視帳本」**：

1. **鑰匙永遠不離開金庫**：業務系統（如訂單、會員、帳務系統）不必把加密鑰匙寫在設定檔裡；需要鎖上敏感資料（身分證、卡號、合約、報表檔案）時，交給 KMS 代為上鎖或解鎖，**降低人為外洩與工程師離職風險**。
2. **多人分持金庫鑰匙（分權制衡）**：啟動金庫時需要多位主管各自輸入自己的解封分片（例如「5 份取 3 份」），任何單一人員都無法單獨打開金庫；遇緊急資安事件時可一鍵「緊急封存」，立即鎖死全部加解密能力。
3. **每筆操作皆留存防竄改帳本**：誰在何時用了哪把鑰匙、成功或失敗，全部連環加密紀錄；就算有人偷改資料庫裡的一筆歷史紀錄，系統也能當場抓出破綻，滿足企業內稽與法遵要求。

## 為企業解決的 4 大痛點

| 常見企業痛點 | 本模組的解方 | 帶來的商業與合規效益 |
| :--- | :--- | :--- |
| **金鑰散落設定檔、權限難控** | 集中託管於開源 **OpenBao** 金庫，嚴禁金鑰落入一般業務資料庫 | 降低資料外洩衝擊面，符合個資保護與最小權限原則 |
| **定期換鑰匙怕系統停機或舊資料解不開** | 內建多版本金鑰輪換與「無明文重加密（Rewrap）」機制 | **零停機換鑰**，舊資料照常可讀、新資料自動換新鎖 |
| **怕被單一雲端廠商鎖死** | 密文採統一自描述格式，並內建多後端「雙讀單寫」路由與密文遷移 API | 已備妥跨引擎路由與遷移骨架，未來僅需掛載雲端 KMS／HSM 適配器即可平滑搬遷，不重寫業務系統 |
| **大量個資／大檔加密怕拖慢系統或漏記稽核** | 本地安全快取（用完自動清零）＋大檔分塊串流＋全覆蓋防竄改稽核鏈 | 兼顧**高併發效能**與 **100% 稽核覆蓋**（連本地快取命中都不漏記） |

## 8 大核心能力一覽（白話場景 × 規格與測試入口）

> 想了解 01～08 如何像「保險箱 ➔ 鑰匙 ➔ 上鎖／蓋章」彼此協作，推薦先閱讀 **[模組關係白話全景](./doc/design/architecture/module-relationships.md)**。

| 模組 | 能力名稱 | 白話比喻與業務場景 | API 前綴（技術） | 設計 | 測試 |
| :---: | :--- | :--- | :--- | :---: | :---: |
| **01** | **金鑰保險箱與解封管理** | 銀行大金庫總開關：多人分片開鎖、緊急一鍵封鎖、定期重發分片 | `/api/v1/kms/barrier/*` | [設計](./doc/design/modules/01-vault-seal.md) | [測試](./doc/testing/01-vault-seal-test-scenarios.md) |
| **02** | **業務金鑰生命週期與 BYOK** | 鑰匙鑄造與汰換：建立新鑰、定期輪換、停用舊版、防誤刪雙重鎖、匯入企業自有金鑰 | `/api/v1/kms/keys/*` | [設計](./doc/design/modules/02-key-lifecycle.md) | [測試](./doc/testing/02-key-lifecycle-test-scenarios.md) |
| **03** | **對稱加解密與無明文重加密** | 小型保險箱上鎖：保護 API Token、敏感設定，換新鑰時免解開明文即可直接換鎖 | `/api/v1/kms/crypto/*` | [設計](./doc/design/modules/03-symmetric-encryption.md) | [測試](./doc/testing/03-symmetric-encryption-test-scenarios.md) |
| **04** | **信封加密與大檔案串流加密** | 高速流水線包裝：應付每秒數千筆個資加密，以及數百 MB～GB 級報表／影像檔加密 | `/api/v1/kms/envelope/*` | [設計](./doc/design/modules/04-envelope-and-stream-encryption.md) | [測試](./doc/testing/04-envelope-streaming-test-scenarios.md) |
| **05** | **非對稱加密、數位簽章與公鑰** | 不可偽造的數位印章：簽發登入憑證（JWT）、電子合約／Webhook 簽章與高速驗章 | `/api/v1/kms/asymmetric/*` | [設計](./doc/design/modules/05-asymmetric-crypto.md) | [測試](./doc/testing/05-asymmetric-crypto-test-scenarios.md) |
| **06** | **訊息驗證碼與安全隨機數** | 防竄改指紋與高安全抽籤：加密欄位搜尋索引（盲索引）、Webhook 驗簽、產生不可預測 Token | `/api/v1/kms/mac/*`, `/random/*` | [設計](./doc/design/modules/06-mac-and-random.md) | [測試](./doc/testing/06-mac-and-random-test-scenarios.md) |
| **07** | **多保護等級與跨後端遷移** | 無痛搬遷金庫：同時掛載新舊加密引擎（雙讀單寫），平滑切換主力引擎與搬移舊密文 | `/api/v1/kms/routing/*` | [設計](./doc/design/modules/07-multi-backend-protection.md) | [測試](./doc/testing/07-multi-backend-routing-test-scenarios.md) |
| **08** | **操作稽核與防竄改追蹤** | 防竄改連鎖帳本：記錄全系統每次存取、一鍵驗證歷史是否遭竄改、即時觀測命中率指標 | `/api/v1/kms/audit/*` | [設計](./doc/design/modules/08-security-audit.md) | [測試](./doc/testing/08-security-audit-test-scenarios.md) |

---

# 技術人員專區：架構、技術棧與快速啟動

## 系統架構總覽

```mermaid
flowchart LR
    Client["業務系統 / Swagger UI<br/>http://localhost:8080/swagger-ui.html"] --> Pres["Presentation Layer<br/>8 組 REST Controllers (01~08)"]
    Pres --> App["Application Layer (100% Pure Java)<br/>35 Inbound UseCases · 17 Outbound Ports"]

    App --> Router["Multi-Backend Router (07)<br/>雙讀單寫 · Virtual Threads 逾時＋退避重試"]
    App --> Cache["ZeroizingCaffeineCache<br/>DEK 三維快取 · 公鑰快取 · 封存/關機自動清零"]
    App --> Audit["AuditCommandService + EDA (08)<br/>同步 SHA-256 上鏈 ➔ Spring Event 發布"]

    Router --> OB["OpenBao 2.6.6 (Port :8200)<br/>Sys Barrier + Transit Engine"]
    Router --> Mem["In-Memory Engine<br/>零依賴測試／副後端演練"]
    App --> DB["MySQL 8 (Spring Data JPA)<br/>kms_key_catalog · kms_audit_log"]
    Audit --> DB
    Audit -.Event.-> Log["Slf4jAuditEventListener (KMS_AUDIT)<br/>可擴充外部 SIEM / Kafka / 告警"]
```

* **純淨六角形核心**：`com.kms.module.application` **100% Pure Java**（零 Spring、零 JPA、零 Lombok、零 Jackson），保留未來掛載外部 `Domain Layer` 或作為獨立 SDK 引入的彈性（開發規範見 [.agents/AGENTS.md](./.agents/AGENTS.md)）。
* **消除廠商鎖定**：對外密文統一封裝為自描述 `kms:v1:<Base64Url>`（含 `providerId`、`keyRef`、`keyVersion` 與確定性 AAD），完全隔離底層 `vault:v1:` 格式。
* **同步上鏈 ＋ EDA 解耦稽核**：先同步寫入防竄改雜湊鏈守住序號連續性與 `Fail-Closed`，成功後透過 Spring Event 廣播給日誌與外部訂閱者（詳見 [audit-eda-design.md](./doc/design/specs/audit-eda-design.md)）。

## 技術棧、框架與中間件一覽

| 類別 | 技術／元件 | 版本 | 在本專案中的職責 |
| :--- | :--- | :---: | :--- |
| **語言與建置** | **Java（JDK LTS）＋ Maven** | `Java 21` | `record` 純資料載體、Virtual Threads 逾時護欄、標準 Maven 專案（零 Lombok） |
| **核心框架** | **Spring Boot** | `4.1.0` | AutoConfiguration 條件裝配、WebMVC REST API、Spring Event EDA、組態管理（`kms.*`） |
| **加密中間件（主力）** | **OpenBao**（Docker） | `2.6.6` | 主力底層 KMS 引擎（Sys Barrier 封存／解封、Transit 加解密、簽章、HMAC、BYOK、Raft） |
| **關聯式資料庫** | **MySQL**（Docker） | `8.0+` | 持久化非機密金鑰目錄（`kms_key_catalog`）與防竄改稽核雜湊鏈（`kms_audit_log`） |
| **OpenBao 客戶端** | **Spring Vault Core** | `4.1.0` | 封裝 OpenBao `/v1/sys/*` 與 `/v1/transit/*` HTTP 介接與連線逾時控制 |
| **持久化框架** | **Spring Data JPA（Hibernate ORM 7）** | Spring Boot BOM | `KeyCatalogEntity`、`AuditLogEntity` 存取與 HikariCP 連線池（支援開關切換） |
| **密碼學與串流** | **JDK JCA ＋ Google Tink** | `Tink 1.16.0` | 本地 AES-256-GCM、RFC 5649 AES-KWP BYOK、本地驗章、Tink `AesGcmHkdfStreaming` 串流加密 |
| **本地安全快取** | **Caffeine** | Spring Boot BOM | DEK 三維安全快取（TTL / 筆數 / 位元組上限）與公鑰快取，驅逐與關機自動記憶體清零 |
| **序列化與雜湊鏈** | **Jackson 3（`tools.jackson`）** | Spring Boot BOM | 字母排序確定性 JSON 序列化，支撐模組 08 SHA-256 雜湊鏈與離線驗鏈 |
| **API 文件與介面** | **SpringDoc OpenAPI 3（Swagger UI）** | `3.2.1` | 自動產出 01～08 全部 REST API 互動式測試介面（`/swagger-ui.html`） |
| **自動化測試** | **JUnit 5 ＋ AssertJ ＋ MockMvc ＋ H2** | Spring Boot BOM | 01～08 全 UseCase BDD 測試、多後端合規測試、H2 JPA 整合測試與實機 OpenBao 測試 |

## 快速啟動（Quick Start）

### 方式 A：完整實機模式（OpenBao 2.6.6 ＋ MySQL 8，預設）

1. **啟動底層中間件**：
   * OpenBao（Port `8200`）：[docker-compose/kms/docker-compose.yml](./docker-compose/kms/docker-compose.yml)
   * MySQL（Port `3306`）：[docker-compose/mysql/docker-compose.yml](./docker-compose/mysql/docker-compose.yml)
2. **建立本機覆寫檔 `src/main/resources/application-local.yml`**（已列入 [.gitignore](./.gitignore)，不會推上 Git）：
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
3. **啟動並開啟 Swagger UI**：執行 [Application.java](./src/main/java/com/kms/module/Application.java)（或 `mvn spring-boot:run`），開啟 `http://localhost:8080/swagger-ui.html`（完整步驟見 [OpenBao 介接操作指南](./doc/maintenance/openbao-integration-guide.md)）。

### 方式 B：零依賴記憶體模式（免 OpenBao、免 MySQL）

適合快速體驗或離線驗證，啟動加上參數：
```bash
--kms.provider=in-memory --kms.persistence.jpa.enabled=false --spring.autoconfigure.exclude=org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration,org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration,org.springframework.boot.data.jpa.autoconfigure.DataJpaRepositoriesAutoConfiguration
```

### 執行測試
```powershell
# 全套單元、整合、合規與 H2 JPA 測試（離線自動略過實機 OpenBao 測試）
mvn clean test

# 真實 OpenBao 2.6.6 端對端實機整合測試
$env:KMS_OPENBAO_LIVE_TEST = "true"
$env:KMS_OPENBAO_TOKEN = "<你的 OpenBao root_token>"
mvn test -Dtest=OpenBaoLiveIntegrationTest
```

## 安全設計護欄

* **記憶體強制清零**：所有明文、DEK、BYOK 材料皆封裝為 `SecretBytes`（`AutoCloseable`）於 `finally` 覆寫歸零；本地快取於金鑰輪換、保險箱封存（`seal`）、切換主力後端或 JVM 關閉時自動驅逐清零。
* **雙重防誤刪與權限隔離**：版本門檻（`PUT /keys/version-policy`）與刪除保護（`PUT /keys/deletion-protection`）拆為獨立端點便於 RBAC 控管；清除金鑰須同時解除 `deletionAllowed=true` 與傳入 `confirmPurge=true`。
* **機密零上版控**：[.gitignore](./.gitignore) 預設排除 `application-local.yml`、`vault-cluster-*.json`、`*unseal*.json`、`*.key`、`*.pem`、`.env` 與 `docker-compose/mysql/data/`。

---

# 全專案文件地圖（Document Index）

> **圖例說明**：`[入門/白話]` 非技術與跨團隊皆宜 ｜ `[架構]` 系統藍圖 ｜ `[規格]` 細部設計 ｜ `[維運]` 部署與 SOP ｜ `[測試]` Swagger 演練 ｜ `[知識庫]` 通用原理

### 1. 架構與藍圖（`doc/design/architecture/` & `doc/BACKLOG.md`）
| 文件 | 適合對象 | 一句話導覽 |
| :--- | :---: | :--- |
| [BACKLOG.md](./doc/BACKLOG.md) | `[規劃/待辦]` | 後續擴充 Backlog：HashiCorp Vault／雲端 KMS／PKCS#11 HSM／Remote 後端、SaaS 多租戶與生產級強化清單 |
| [module-relationships.md](./doc/design/architecture/module-relationships.md) | `[入門/白話]` | 用白話全景圖看懂 01 保險箱、02 業務金鑰與 03～08 模組的協作關係 |
| [module-breakdown.md](./doc/design/architecture/module-breakdown.md) | `[入門/架構]` | 01～08 業務功能模組切分邊界與實作里程碑總覽 |
| [kms-module-architecture.md](./doc/design/architecture/kms-module-architecture.md) | `[架構]` | 六角形架構分層、Port 契約、DTO 規範與 `kms:v1` 密文封裝總覽 |
| [tech-stack-java-springboot4-openbao.md](./doc/design/architecture/tech-stack-java-springboot4-openbao.md) | `[架構]` | Java 21 + Spring Boot 4.1.0 + OpenBao 技術選型、分工邊界與套件評估 |
| [ports-catalog.md](./doc/design/architecture/ports-catalog.md) | `[架構]` | 全系統 **52 個 Port**（35 Inbound UseCases ＋ 17 Outbound Ports）獨立總表 |
| [port-to-adapter-traceability.md](./doc/design/architecture/port-to-adapter-traceability.md) | `[架構]` | 各模組 **Outbound Port ➔ Adapter ➔ 底層技術物件** 全鏈路 Mermaid 圖與對照表 |

### 2. 技術規格與擴充設計（`doc/design/specs/`）
| 文件 | 適合對象 | 一句話導覽 |
| :--- | :---: | :--- |
| [encryption-modes-comparison.md](./doc/design/specs/encryption-modes-comparison.md) | `[入門/規格]` | 文字直接加密（`0x01`）、高併發信封加密（`0x02`）與大檔案串流加密（`KMSS`）三種模式實作規格、格式與選型對照 |
| [cryptographic-algorithms.md](./doc/design/specs/cryptographic-algorithms.md) | `[規格]` | 本系統加密演算法白名單、參數鎖定、01～08 API 落點、黑名單治理與選型查表 |
| [persistence-entity-design.md](./doc/design/specs/persistence-entity-design.md) | `[規格]` | MySQL / JPA Entity 設計（`KeyCatalogEntity`、`AuditLogEntity` 欄位字典、續鏈、分流與 DDL） |
| [audit-eda-design.md](./doc/design/specs/audit-eda-design.md) | `[規格]` | 安全稽核與日誌記錄 EDA 設計（`AuditCommandService`、Spring Event、Fail-Closed 與 SIEM 擴充） |
| [saas-multi-tenancy-design.md](./doc/design/specs/saas-multi-tenancy-design.md) | `[擴充規格]` | SaaS 多租戶擴充藍圖（OpenBao Namespaces `X-Vault-Namespace`、五大護欄與舊資料遷移） |

### 3. 業務模組規格書（`doc/design/modules/`）
* `[規格]` [01 保險箱與解封](./doc/design/modules/01-vault-seal.md) ｜ [02 金鑰生命週期](./doc/design/modules/02-key-lifecycle.md) ｜ [03 對稱加解密](./doc/design/modules/03-symmetric-encryption.md) ｜ [04 信封與串流](./doc/design/modules/04-envelope-and-stream-encryption.md) ｜ [05 非對稱與簽章](./doc/design/modules/05-asymmetric-crypto.md) ｜ [06 MAC 與亂數](./doc/design/modules/06-mac-and-random.md) ｜ [07 多後端路由](./doc/design/modules/07-multi-backend-protection.md) ｜ [08 安全稽核](./doc/design/modules/08-security-audit.md)

### 4. 維運與操作手冊（`doc/maintenance/`）
| 文件 | 適合對象 | 一句話導覽 |
| :--- | :---: | :--- |
| [openbao-integration-guide.md](./doc/maintenance/openbao-integration-guide.md) | `[維運]` | OpenBao 2.6.6 Docker 部署拓撲、Token 本機注入與實機驗證步驟 |
| [key-rotation-workflow.md](./doc/maintenance/key-rotation-workflow.md) | `[維運]` | 金鑰替換與輪換標準作業程序（4 大情境 API 呼叫順序、時序圖與回滾護欄） |

### 5. OpenAPI 測試手冊與範本（`doc/testing/`）
* `[測試]` 模組 01～08 Swagger UI 測試手冊：[01](./doc/testing/01-vault-seal-test-scenarios.md) ｜ [02](./doc/testing/02-key-lifecycle-test-scenarios.md) ｜ [03](./doc/testing/03-symmetric-encryption-test-scenarios.md) ｜ [04](./doc/testing/04-envelope-streaming-test-scenarios.md) ｜ [05](./doc/testing/05-asymmetric-crypto-test-scenarios.md) ｜ [06](./doc/testing/06-mac-and-random-test-scenarios.md) ｜ [07](./doc/testing/07-multi-backend-routing-test-scenarios.md) ｜ [08](./doc/testing/08-security-audit-test-scenarios.md)
* `[測試]` SaaS 多租戶測試計畫：[saas-multi-tenancy-test-scenarios.md](./doc/testing/saas-multi-tenancy-test-scenarios.md)
* `[測試]` 模組 04 大檔案串流加密範本檔：[report.txt](./doc/testing/templates/report.txt)

### 6. 技術知識庫（`doc/knowledge/`）
> 專為不熟悉 KMS 或密碼學的成員設計的**系統化入門知識庫**（建議依編號 1 ➔ 8 依序閱讀，專案無關，完整涵蓋模組 01～08 背後的所有關鍵觀念）：

| 順序 | 文件 | 涵蓋模組背景 | 一句話導覽 |
| :-: | :--- | :---: | :--- |
| **1** | [open-bao.md](./doc/knowledge/open-bao.md) | 全域 / 01 | 認識主力金庫中間件 OpenBao（起源、MPL-2.0、核心引擎、部署提醒與雙層加密） |
| **2** | [key-hierarchy-and-lifecycle-guide.md](./doc/knowledge/key-hierarchy-and-lifecycle-guide.md) | **01、02** | 五層金鑰階層（Unseal ➔ Root ➔ Barrier ➔ KEK ➔ DEK）、封存／解封／Rekey、多版本生命週期、用途隔離與 BYOK |
| **3** | [kek-and-dek-guide.md](./doc/knowledge/kek-and-dek-guide.md) | **02、03、04** | **KEK 與 DEK 專篇**：母鑰 vs 工作鑰匙比喻、為何拆兩層、加解密協作流程、DEK 三種壽命策略與常見 FAQ |
| **4** | [encryption-patterns-guide.md](./doc/knowledge/encryption-patterns-guide.md) | **03、04** | 直接對稱（Rewrap）、信封加密（三維快取＋BoundAAD）與大檔串流（OAE2＋魔數防 DoS）核心機制 |
| **5** | [aad-guide.md](./doc/knowledge/aad-guide.md) | **03、04、多租戶** | AAD（額外認證資料）白話原理、密文貼換攻防、長度前綴確定性序列化、欄位設計紅線與 6 大實務場景 |
| **6** | [digital-signature-and-mac-guide.md](./doc/knowledge/digital-signature-and-mac-guide.md) | **05、06** | 加密 vs 簽章 vs HMAC vs 雜湊、本地公鑰快取驗章、PEM/DER/SPKI/PKCS#8 格式、可搜尋盲索引與常數時間比對 |
| **7** | [kms-resilience-and-audit-guide.md](./doc/knowledge/kms-resilience-and-audit-guide.md) | **07、08** | 雙讀單寫零停機金庫遷移、Fail-Closed vs Fail-Open 稽核、防竄改雜湊鏈盲區補強與容錯重試紅線 |
| **8** | [cryptographic-algorithms-guide.md](./doc/knowledge/cryptographic-algorithms-guide.md) | **進階總參考** | 現代密碼學底層演算法原理解析、本專案各演算法落點標註與 8 大工程踩坑 |
