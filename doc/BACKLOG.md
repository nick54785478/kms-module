# KMS Module Backlog（後續擴充與演進待辦清單）

> **文件定位**：集中追蹤 `kms-module` 已完成核心底座（模組 01～08）之後，規劃中的**外部後端引擎擴充、多租戶演進、生產級強化與文件同步事項**。  
> **關聯藍圖**：[module-breakdown.md](./design/architecture/module-breakdown.md) ｜ [07-multi-backend-protection.md](./design/modules/07-multi-backend-protection.md) ｜ [saas-multi-tenancy-design.md](./design/specs/saas-multi-tenancy-design.md)

---

## 狀態圖例
* `⏳ Planned`：已納入規劃，尚未開始實作
* `📐 Designed`：已有完整設計文件／測試計畫，待排程開發
* `📝 Doc Sync`：程式碼已完成，待同步更新早期設計文件

---

## 1. 模組 07：多保護等級與外部後端引擎擴充

> 目前模組 07 已具備 `CryptoBackendRouterPort`、`MultiBackendCryptoRouterAdapter`（雙讀單寫＋跨引擎密文遷移 `/routing/migrate`）與 JDK 21 Virtual Threads `ResilientCallExecutorAdapter` 骨架，內建 **`openbao`**（主力）與 **`in-memory`**（測試／演練副後端）。以下為待擴充之外部後端 Adapter：

| 編號 | 項目 | 目標 `providerId` | 保護等級 | 狀態 | 設計重點與實作備註 |
| :---: | :--- | :--- | :---: | :---: | :--- |
| **BL-01** | **Vault 相容引擎多實例參數化（OpenBao ↔ HashiCorp Vault 通用／雙連）** | `hashicorp-vault` / 自訂多實例 | `SOFTWARE` / `HSM` | `⏳ Planned` | **單連情境已可直接通用**：現有 `spring-vault-core` 客戶端呼叫標準 `/v1/sys/*` 與 `/v1/transit/*`，僅改 `kms.openbao.uri`／`token` 即可直連 HashiCorp Vault（無須重寫一套 Client）。<br>**雙連遷移待補強**：將 6 支 `OpenBao*Adapter` 內常數 `PROVIDER_ID` 改為建構子參數注入，並於 `KmsProperties` 支援多組 Vault 相容連線組態，即可**複用同一套程式碼**同時註冊 `hashicorp-vault` 與 `openbao` 進行零停機雙讀單寫與 `/routing/migrate`（另留意 Vault Namespaces 僅 Enterprise 版提供與 BSL 1.1 授權邊界）。 |
| **BL-02** | **雲端 KMS 後端適配器（GCP / AWS / Azure）** | `gcp-kms` / `aws-kms` / `azure-kv` | `SOFTWARE` / `HSM` | `⏳ Planned` | 實作現有 6 組 Outbound Ports（Lifecycle / Symmetric / DataKey / Asymmetric / MacRandom），讓地端 OpenBao 與公有雲 KMS 可透過模組 07 並存雙讀並以 `/routing/migrate` 平滑上雲或跨雲遷移。 |
| **BL-03** | **硬體 HSM 後端適配器（PKCS#11）** | `pkcs11` | `HSM` | `⏳ Planned` | 透過 `SunPKCS11`（或 `ipkcs11wrapper`）對接 **SoftHSM2**（CI 測試）與實體 FIPS 140-3 HSM，滿足金融／高合規客戶之硬體保護等級需求。 |
| **BL-04** | **遠端 KMS 微服務適配器（Remote）** | `remote` | `EXTERNAL` | `⏳ Planned` | 基於 Spring Framework 7 `@HttpExchange` `RestClient`（或 gRPC），供未來抽出獨立 `kms-service` 微服務時，宿主業務系統零改碼切換為遠端呼叫。 |
| **BL-05** | **全後端統一合規測試套件（Conformance Suite）** | 全部後端 | — | `⏳ Planned` | 補齊跨後端參數化合規測試（含 Testcontainers `openbao/openbao`、HashiCorp Vault 容器與 SoftHSM2），確保新增引擎 100% 符合相同錯誤碼與密碼學行為。 |

---

## 2. SaaS 多租戶架構落地

| 編號 | 項目 | 狀態 | 設計重點與對應文件 |
| :---: | :--- | :---: | :--- |
| **BL-06** | **SaaS 多租戶隔離實作（OpenBao Namespaces）** | `📐 Designed` | 依 [saas-multi-tenancy-design.md](./design/specs/saas-multi-tenancy-design.md) 落地：`TenantId` 白名單基元、`TenantContextFilter`、`X-Vault-Namespace` 動態注入、快取鍵租戶前綴、AAD 強制注入 `__kms_tenant`、`kms_key_catalog` 複合主鍵與既有資料無停機雙讀遷移；驗收依據 [saas-multi-tenancy-test-scenarios.md](./testing/saas-multi-tenancy-test-scenarios.md)。 |

---

## 3. 生產環境高可用與安全強化

| 編號 | 項目 | 狀態 | 設計重點與實作備註 |
| :---: | :--- | :---: | :--- |
| **BL-07** | **多副本稽核雜湊鏈分散式鎖與冷熱歸檔** | `⏳ Planned` | 多台 KMS 實例共用同一 MySQL `kms_audit_log` 時，將 `JpaAuditTrailRepositoryAdapter` 的 JVM 內 `ReentrantLock` 升級為資料庫鏈頭列鎖（`SELECT ... FOR UPDATE`）並對 `sequence_number` 加上 `UNIQUE` 約束；規劃定期歸檔與檢查點錨點（Checkpoint Anchor Hash），詳見 [persistence-entity-design.md](./design/specs/persistence-entity-design.md)。 |
| **BL-08** | **OpenBao 生產級認證與 Auto-Unseal 範本** | `⏳ Planned` | 補齊 AppRole、Kubernetes ServiceAccount 與 mTLS 憑證自動續期認證實作（取代本機開發用靜態 Token），並整理 OpenBao Cloud / Transit Auto-Unseal 部署範本。 |
| **BL-09** | **資料庫 Schema 版本控管（Flyway / Liquibase）** | `⏳ Planned` | 將正式環境 `spring.jpa.hibernate.ddl-auto` 收斂為 `validate`，並納入版本化 SQL Migration 腳本管理 `kms_key_catalog` 與 `kms_audit_log`（含未來多租戶欄位演進）。 |

---

## 4. 文件對齊與整理

| 編號 | 項目 | 狀態 | 說明 |
| :---: | :--- | :---: | :--- |
| **BL-10** | **同步更新 `07-multi-backend-protection.md`** | `📝 Doc Sync` | 將早期規劃草稿中的舊 `CryptoEnginePort`、Resilience4j 與多子模組描述，更新對齊現行 6 組 ISP Port、`CryptoBackendRouterPort`、JDK 21 Virtual Threads `ResilientCallExecutorAdapter` 與實際 REST API（`/routing/providers`、`/primary`、`/migrate`），並勾選已通過的驗收項目。 |
