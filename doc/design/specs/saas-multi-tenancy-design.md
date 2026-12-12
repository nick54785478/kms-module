# KMS SaaS 多租戶擴充實作設計文件（OpenBao Namespaces＋多後端分級隔離）

> **架構總覽**：[kms-module-architecture.md](../architecture/kms-module-architecture.md)  
> **模組關係全景**：[module-relationships.md](../architecture/module-relationships.md)  
> **多後端路由規格**：[07-multi-backend-protection.md](../modules/07-multi-backend-protection.md)  
> **對應測試手冊**：[saas-multi-tenancy-test-scenarios.md](../../testing/saas-multi-tenancy-test-scenarios.md)  
> **技術基準**：Java 21 + Spring Boot 4.1.0 + OpenBao 2.6.6+（開源內建 **Namespaces** `X-Vault-Namespace` + Transit Secrets Engine）

---

## 1. 擴充目標與設計原則

在 SaaS 平台上同時服務數十至數百家企業客戶時，KMS 必須同時達成 **「低維運成本（共用單座高可用 OpenBao 叢集）」** 與 **「嚴格加密邊界隔離（零跨租戶金鑰與快取外洩）」**，並保留大客戶升級獨立金庫的彈性：

### 分級多租戶隔離策略（Tiered Multi-Tenancy）

| 客戶分級 | 隔離機制 | 底層 OpenBao 部署 | 適用對象 |
| :--- | :--- | :--- | :--- |
| **標準 SaaS 企業租戶（主力）** | **OpenBao Namespaces**（`X-Vault-Namespace: <tenantId>`）＋每租戶獨立 `transit/` 引擎＋獨立 Policy | **共用 1 座高可用 OpenBao 叢集** | 95% 以上 SaaS 企業客戶（成本低、開通秒級完成） |
| **VIP／高法遵金融客戶（選配升級）** | 結合 **模組 07（`MultiBackendCryptoRouterAdapter`）** 註冊專屬後端（`providerId = "openbao-vip-bank"` 或 `pkcs11-hsm`） | 獨立實體 OpenBao 叢集或專屬 HSM | 法規硬性要求獨立 Root Key 與獨立 Seal／Unseal 分片之大型機構 |

> **架構邊界聲明（遵循 [.agents/AGENTS.md](../../../.agents/AGENTS.md)）**：`kms-module` 僅負責「技術層級之租戶加密隔離與 OpenBao Namespace 調度」，不包含商業訂閱方案、帳單或組織權限模型（該部分保留於宿主系統之 Domain Layer）。

---

## 2. 系統拓撲與請求流向

```mermaid
flowchart LR
    Req["業務請求<br/>Header: X-Kms-Tenant: corp-a<br/>(或由 JWT tenant_id 萃取)"] --> Filter["TenantContextFilter<br/>(驗證白名單格式，防 Header 注入)"]
    Filter --> UseCase["Application Layer UseCases<br/>(02~07 全部共用純 Java 介面)"]

    UseCase -->|"1. 強制注入保留 AAD<br/>__kms_tenant=corp-a"| AAD["AadContext<br/>(防跨租戶密文替換)"]
    UseCase -->|"2. 快取鍵強制加上租戶前綴<br/>dek:v1:corp-a:keys/..."| Cache["ZeroizingCaffeineCache<br/>(防跨租戶 DEK/公鑰快取汙染)"]
    UseCase -->|"3. 帶入 X-Vault-Namespace: corp-a"| OB["單座 OpenBao 2.6.6 叢集"]

    subgraph OB["OpenBao 叢集（單一全局 Barrier）"]
        NS_A["Namespace: corp-a/<br/>└─ transit/ (獨立金鑰與政策)"]
        NS_B["Namespace: corp-b/<br/>└─ transit/ (獨立金鑰與政策)"]
    end
```

---

## 3. 五大強制安全護欄（Multi-Tenant Guardrails）

實作 SaaS 多租戶時，以下 5 項安全機制為**硬性必做（缺一不可）**：

### 3.1 嚴格 `TenantId` 白名單基元（防 Header 注入與路徑穿越）
* 新增純 Java 值物件：`com.kms.module.application.shared.security.TenantId`
* 僅允許正規表達式 `^[a-z0-9][a-z0-9-]{1,62}$`（長度 2～63，小寫英數與連字號），嚴禁 `/`、`..`、空白、`\r\n`、`root`、`sys`、`cubbyhole` 等保留字。
* 當啟用 `kms.tenancy.enabled=true` 且 `require-tenant-header=true` 時，任何缺少或格式非法之租戶請求一律拒絕並回傳 `400 INVALID_ARGUMENT`。

### 3.2 本地快取鍵強制帶入 `tenantId`（杜絕快取跨租戶汙染）
* **原單租戶快取鍵**：`dek:v1:{keyRef}`、`pubkey:{keyRef}:v{ver}`
* **SaaS 多租戶快取鍵**：
  * DEK 快取：`dek:v1:{tenantId}:{keyRef}`
  * 公鑰快取：`pubkey:{tenantId}:{keyRef}:v{ver}`
* 確保 `corp-a` 與 `corp-b` 即使建立完全同名的 `keys/orders-payment-kek`，也絕不會命中彼此的記憶體快取；且單一租戶停權時只需呼叫 `cacheCleanerPort.invalidateByPrefix("dek:v1:" + tenantId + ":")` 與 `"pubkey:" + tenantId + ":"` 即可精準清零該租戶快取，不影響其他租戶效能。

### 3.3 AAD 強制綁定租戶識別（杜絕跨租戶密文複製攻擊）
* 無論上層呼叫端是否提供業務 `aad`，`SymmetricCryptoCommandService` 與 `EnvelopeCryptoCommandService` 於多租戶模式下皆會於正規化 AAD 中隱式寫入系統保留欄位：
  * `__kms_tenant = {tenantId}`
* 若攻擊者將 `corp-a` 資料庫中的密文複製貼上到 `corp-b`，即使兩個租戶金鑰名稱相同，解密端在 AEAD 驗章階段亦會立即失敗並拋出 `400 INTEGRITY_CHECK_FAILED`。

### 3.4 OpenBao `X-Vault-Namespace` 動態隔離與最小權限 Policy
* 每建立一個租戶 `corp-a`，自動化開通流程依序呼叫 OpenBao Sys API：
  1. `POST /v1/sys/namespaces/corp-a` — 建立獨立 Namespace。
  2. 帶 Header `X-Vault-Namespace: corp-a` 呼叫 `POST /v1/sys/mounts/transit`（`{"type":"transit"}`）— 為該租戶掛載獨立 Transit 引擎。
  3. （生產建議）在 `corp-a` 內建立專屬最小權限 Policy，禁止跨 Namespace 存取與存取根命名空間 `/sys/*`。
* 在 `SpringVault` 層透過 `ClientHttpRequestInterceptor` 依據當前請求的 `TenantId` 動態注入 `X-Vault-Namespace: <tenantId>`（**不需為每家租戶建立一個 Spring Bean**，記憶體與連線池完全共用！）。

### 3.5 選配資料庫目錄（`kms_key_catalog`）租戶隔離
* 若開啟 `kms.persistence.jpa.enabled=true`，於 `KeyCatalogEntity` 擴充 `tenant_id VARCHAR(64) NOT NULL DEFAULT 'default'` 欄位：
  * 主鍵／唯一索引升級為複合唯一鍵 `UNIQUE (tenant_id, key_ref)`。
  * 所有 `KeyCatalogRepositoryPort` 查詢皆強制帶入 `tenantId` 條件過濾，杜絕跨租戶列表洩漏。

---

## 4. 六角形架構程式碼擴充清單

### 4.1 Application Layer（純 Java，零框架依賴）

| 分層套件 | 建議類別名稱（遵循 AGENTS.md 十大命名規範） | 職責說明 |
| :--- | :--- | :--- |
| `application/shared/security/` | `TenantId` | 不可變租戶識別安全基元（白名單驗證＋保留字阻擋） |
| `application/shared/command/tenant/` | `ProvisionTenantVaultCommand`<br>`SuspendTenantVaultCommand` | 開通新企業租戶金庫空間／停用租戶空間命令 |
| `application/shared/query/tenant/` | `ListTenantVaultsQuery` | 查詢已開通租戶清單查詢物件 |
| `application/shared/dto/tenant/` | `TenantVaultProvisionedResult`<br>`TenantVaultSuspendedResult` | 開通／停用結果純資料載體 |
| `application/shared/view/tenant/` | `TenantVaultSearchedView` | 租戶清單投影視圖 |
| `application/port/in/tenant/` | `ProvisionTenantVaultUseCase`<br>`SuspendTenantVaultUseCase`<br>`ListTenantVaultsUseCase` | 租戶金庫生命週期對外業務合約 |
| `application/port/out/tenant/` | `TenantContextResolverPort`<br>`TenantNamespaceProvisionerPort` | 取得當前請求租戶上下文／對接 OpenBao Namespace 管理 |
| `application/service/tenant/` | `TenantVaultCommandService`<br>`TenantVaultQueryService` | 編排租戶開通、快取清零與 `ADMIN_ACTIVITY` 稽核紀錄 |
| `application/assembler/` | `TenantVaultResultAssembler` | 應用層結果與視圖組裝器 |

### 4.2 Infrastructure Layer（OpenBao 介接與上下文傳播）

| 套件 | 建議類別名稱 | 職責說明 |
| :--- | :--- | :--- |
| `infrastructure/tenant/` | `ThreadLocalTenantContextHolder`<br>`OpenBaoNamespaceHeaderInterceptor` | 請求期暫存 `TenantId`（`finally` 必清除）；自動於對 OpenBao 的 HTTP 請求注入 `X-Vault-Namespace` |
| `infrastructure/openbao/` | `OpenBaoNamespaceClient`<br>`SpringVaultOpenBaoNamespaceClient` | 呼叫 `/v1/sys/namespaces/{id}` 與租戶內 `/v1/sys/mounts/transit` |
| `infrastructure/adapter/` | `OpenBaoTenantNamespaceProvisionerAdapter`<br>`InMemoryTenantNamespaceProvisionerAdapter` | 實作 `TenantNamespaceProvisionerPort`（同步支援零依賴 `in-memory` 單元測試！） |

### 4.3 Presentation Layer（REST API 與過濾器）

| 端點 | HTTP 方法 | 對應 UseCase | 說明 |
| :--- | :---: | :--- | :--- |
| `/api/v1/kms/tenants` | `POST` | `ProvisionTenantVaultUseCase` | 開通新企業租戶（建 OpenBao Namespace + 掛載 `transit/`） |
| `/api/v1/kms/tenants` | `GET` | `ListTenantVaultsUseCase` | 列出目前已開通之企業租戶空間與狀態 |
| `/api/v1/kms/tenants/{tenantId}/suspend` | `POST` | `SuspendTenantVaultUseCase` | 緊急停用單一租戶（阻斷存取並精準清零該租戶快取，不影響其他租戶） |

* 另於 `presentation/filter/` 新增 `KmsTenantContextFilter`：讀取 `X-Kms-Tenant` Header（或由宿主 Spring Security JWT `tenant_id` 轉換），驗證並寫入 `ThreadLocalTenantContextHolder`，且於 `finally` 強制清空避免執行緒池汙染。

---

## 5. 組態規格（`application.yml` 擴充）

```yaml
kms:
  tenancy:
    # 預設 false（向下相容現有單租戶模式）；升級 SaaS 時改為 true
    enabled: ${KMS_TENANCY_ENABLED:false}
    # HTTP 租戶識別 Header 名稱
    header-name: X-Kms-Tenant
    # 啟用多租戶時是否強制每個業務 API（模組 02~07）必帶租戶識別
    require-tenant-header: true
    # 允許預設單租戶模式使用的預設命名空間（空字串代表 OpenBao root namespace）
    default-tenant: ""
    # 租戶開通時是否自動於該 Namespace 下掛載 transit/ 引擎
    auto-mount-transit: true
```

---

## 6. 與模組 07（多後端路由）的升級協作：VIP 客戶搬遷

當原本位於共用 OpenBao Namespace `corp-vip` 的大型企業客戶要求升級成 **獨立實體 OpenBao 叢集或專屬 HSM** 時：
1. 維運部署專屬 OpenBao 節點並透過模組 07 註冊新的 `CryptoBackendRegistration`（例如 `providerId = "openbao-corp-vip"`）。
2. 為 `corp-vip` 的路由規則切換主力寫入至 `"openbao-corp-vip"`（雙讀單寫零停機）。
3. 批次呼叫 `POST /api/v1/kms/routing/migrate`（帶 `X-Kms-Tenant: corp-vip` 與 `targetProviderId: "openbao-corp-vip"`），將舊共用 Namespace 密文無縫搬遷至專屬金庫。
4. 確認零殘留後停用原共用 Namespace 並銷毀舊金鑰。

---

## 7. 分階段落地路線圖

1. **Phase 1（核心基元與上下文）**：建立 `TenantId`、`TenantContextResolverPort`、`KmsTenantContextFilter`，改造 DEK／公鑰快取鍵前綴與 AAD 隱式 `__kms_tenant` 綁定。
2. **Phase 2（OpenBao Namespace 實作）**：實作 `OpenBaoNamespaceHeaderInterceptor`、`SpringVaultOpenBaoNamespaceClient` 與 `InMemoryTenantNamespaceProvisionerAdapter`。
3. **Phase 3（租戶管理 API 與 JPA 擴充）**：實作 `TenantVaultController` 與 `KeyCatalogEntity` `tenant_id` 複合索引。
4. **Phase 4（安全驗證）**：依 [saas-multi-tenancy-test-scenarios.md](../../testing/saas-multi-tenancy-test-scenarios.md) 完成跨租戶滲透隔離測試與 OpenBao 2.6.6 實機端對端測試。
