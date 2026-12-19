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

## 7. 單租戶升級多租戶：既有舊資料零停機遷移策略

從既有單租戶部署升級為 SaaS 多租戶架構時，必須正視兩項底層限制：
1. **OpenBao 金鑰不可跨 Namespace 搬移**：業務金鑰預設 `exportable = false`，OpenBao 亦無將 `root/transit/keys/*` 原地移入 `corp-a/transit/keys/*` 的指令。
2. **新舊密文 AAD 差異**：單租戶時期的舊密文於 `root` Namespace 加密且**未含** `__kms_tenant`；多租戶模式下若直接以強制注入 `__kms_tenant` 之邏輯解密舊密文，將立即觸發 `400 INTEGRITY_CHECK_FAILED`。

因此，舊資料依性質分為 **4 類**，採 **「保留 `root` 唯讀相容 ＋ 雙讀單寫 ＋ 背景批次遷移」** 零停機策略處理：

### 7.1 OpenBao 舊金鑰與業務資料庫舊密文（對稱／信封／串流）

1. **明確區分新舊密文格式（避免猜測或 try-catch 兩次解密）**：
   * **舊單租戶密文**：既有的 `kms:v1:...`（`providerId = "openbao"`，無租戶標記，對應 OpenBao `root` Namespace 且無 `__kms_tenant`）。
   * **新多租戶密文**：透過信封版本升級（如 `kms:v2:...` 內含 `tenantId`）或明確標記多租戶 `providerId`（如 `openbao-ns`），解密端讀取標頭即可精準分流。
2. **單寫（新資料進專屬 Namespace）**：為原單租戶企業建立正式 Namespace（如 `corp-legacy`）與新金鑰，所有新增／更新寫入一律帶 `X-Vault-Namespace: corp-legacy` 並強制綁定 `__kms_tenant=corp-legacy`。
3. **雙讀（歷史密文自動回退）**：讀到舊單租戶密文時，先於業務層／權限層驗證當前呼叫租戶具備讀取歷史資料之授權（禁止新加入之其他租戶讀取舊密文），再路由至 OpenBao `root` Namespace（不帶 `X-Vault-Namespace`）且**不注入** `__kms_tenant` 還原明文。
4. **背景批次遷移（複用模組 07 遷移能力）**：透過背景任務掃描業務資料庫仍為舊格式的密文，執行「`root` Namespace 解密（無 `__kms_tenant`）→ 目標租戶 Namespace 重加密（帶 `__kms_tenant`）→ 寫回資料庫」，中間明文全程於受控 `SecretBytes` 執行並即時 `zeroize`。
5. **舊金鑰安全退場**：確認業務資料庫舊密文歸零且稽核指標已無 `root` 舊金鑰流量後，依 [key-rotation-workflow.md](../../maintenance/key-rotation-workflow.md) 先停用解密觀測一段時間，最後才解鎖 `deletionAllowed` 清除舊金鑰，使 `root` Namespace 回歸純平台管理面（`/sys/*`）。

> **過渡期替代選項（僅限唯一既有大客戶且暫不重加密歷史資料）**：可暫時將該首位既有客戶映射至 `namespace = ""`（沿用 `root`），第 2 家以後的新租戶全數建立獨立 Namespace；但長期考量權限邊界純淨度，仍建議安排背景批次遷移出 `root`。

### 7.2 非對稱簽章（模組 05）與 HMAC 盲索引（模組 06）

* **非對稱簽章（JWT / 電子合約）**：新簽發改用租戶 Namespace 新私鑰並在 JWT `kid` 標記來源；尚未過期之舊 Token／歷史簽章依 `kid` 指向 `root` 舊公鑰驗章，待自然過期後退場。
* **HMAC 盲索引（Blind Index）**：因新 Namespace HMAC 金鑰不同會產出不同雜湊值，遷移期採**雙查＋背景重算**：查詢時先以新租戶 HMAC 查詢，查無再回退以 `root` 舊 HMAC 查詢；同步由背景任務以新租戶 HMAC 重算補齊欄位，全量完成後關閉舊索引回退。

### 7.3 MySQL 持久化中繼資料（`kms_key_catalog` 與 `kms_audit_log`）

| 資料表 | 舊資料遷移做法 | 關鍵注意事項 |
| :--- | :--- | :--- |
| **`kms_key_catalog`** | DDL 新增 `tenant_id VARCHAR(64) NOT NULL DEFAULT 'root'`，既有資料歸屬 `'root'`，並將原 `UNIQUE (key_ref)` 升級為複合唯一鍵 `UNIQUE (tenant_id, key_ref)`。 | 屬於可重建之目錄索引，補上 `tenant_id` 後即可讓各租戶自由使用同名 `keyRef`。 |
| **`kms_audit_log`** | **嚴禁對歷史紀錄執行 `UPDATE`！**<br>新增可為 `NULL` 之 `tenant_id` 欄位；既有舊紀錄維持 `tenant_id = NULL`，並於 `CanonicalAuditJsonSerializer` 規定「`tenantId == null` 時略過該欄位不參與雜湊序列化」，新多租戶事件才寫入 `tenantId` 並續接於最新 `headHash` 之後。 | 模組 08 `entry_hash` 依歷史欄位計算 SHA-256 雜湊鏈；**改動任一舊紀錄或舊紀錄序列化結構，皆會導致 `POST /api/v1/kms/audit/verify` 立即斷鏈**。 |

### 7.4 本地快取（Caffeine）

* 滾動重啟啟用 `kms.tenancy.enabled=true` 時記憶體快取自然清空並切換為 `dek:v1:{tenantId}:{keyRef}` 與 `pubkey:{tenantId}:{keyRef}:v{ver}`；若歷史資料雙讀過程需暫存 `root` 公鑰，快取鍵亦須顯式加上 `root:` 前綴，避免與任何租戶名稱衝突。

---

## 8. 對原有 01～08 模組與基礎設施之影響盤點

本擴充透過 `kms.tenancy.enabled` 開關控制向下相容：
* **`enabled = false`（預設）**：原有 01～08 全部 REST API、密文格式與既有單元測試 **100% 零破壞、零行為異動**。
* **`enabled = true`（多租戶模式）**：租戶識別統一由 HTTP Header（`X-Kms-Tenant`）或 JWT 進入 `TenantContextResolverPort`，因此 **02～07 原有 Request／Response JSON 契約維持不變**，改動集中於橫切關注點（AAD、快取鍵、OpenBao Interceptor 與持久化欄位）：

| 模組／層級 | 影響程度 | 具體調整內容 | 既有 API 契約 |
| :--- | :---: | :--- | :---: |
| **01. Vault & Seal** | 🟢 極低（0 業務改動） | 共用單座 OpenBao 全局 Barrier；`OpenBaoNamespaceHeaderInterceptor` 必須**明確排除 `/v1/sys/*`**，不可對 Barrier API 注入 `X-Vault-Namespace`。 | 不變 |
| **02. Key Lifecycle & BYOK** | 🟡 輕微 | `KeyLifecycleCommandService` 快取失效前綴加入 `tenantId`；`KeyCatalogEntity` 擴充 `tenant_id` 與複合唯一索引。 | 不變 |
| **03. Symmetric Encryption** | 🟠 中等（核心） | `SymmetricCryptoCommandService` 寫入強制於 AAD 注入 `__kms_tenant`；解密／Rewrap 加入舊單租戶密文雙讀分流。 | 不變 |
| **04. Envelope & Streaming** | 🟠 中等（核心） | `EnvelopeCryptoCommandService` 之 `BoundAAD` 納入 `__kms_tenant`、DEK 快取鍵加入 `tenantId`；舊信封／`.kms` 串流檔支援雙讀分流。 | 不變 |
| **05. Asymmetric Crypto** | 🟡 輕微 | 公鑰快取鍵加入 `tenantId` 前綴；簽章／解密透過 Interceptor 自動切換租戶 Namespace。 | 不變 |
| **06. MAC & Randomness** | 🟢 極低 | `mac/sign` 與 `mac/verify` 透過 Interceptor 自動切換 Namespace；`random/bytes` 完全無狀態零改動。 | 不變 |
| **07. Multi-Backend Routing** | 🟡 小幅擴充 | 擴充 `RoutingCommandService.migrateCiphertext` 支援「`root` 舊密文（無 `__kms_tenant`）→ 租戶 Namespace 新密文（帶 `__kms_tenant`）」批次遷移。 | 僅選配新增遷移參數 |
| **08. Security Audit** | 🟡 輕微 | `AuditEventRecord`／`AuditLogEntity` 新增可為 `NULL` 之 `tenant_id`，並維持 `tenantId == null` 舊鏈相容序列化。 | 僅查詢選配加 `?tenantId=` |
| **OpenBao 基礎設施層** | 🟢 低耦合 | 於 Spring Vault 掛載共用 `OpenBaoNamespaceHeaderInterceptor`，**既有 6 支 `SpringVaultOpenBao*Client` 免重寫**。 | — |
| **In-Memory 測試引擎** | 🟢 低耦合 | `InMemoryKeyStore` 內部儲存表鍵值調整為 `tenantId + ":" + canonicalKeyPath`，離線測試即可驗證跨租戶隔離。 | — |

---

## 9. 分階段落地路線圖

1. **Phase 1（核心基元與上下文）**：建立 `TenantId`、`TenantContextResolverPort`、`KmsTenantContextFilter`，改造 DEK／公鑰快取鍵前綴與 AAD 隱式 `__kms_tenant` 綁定。
2. **Phase 2（OpenBao Namespace 實作）**：實作 `OpenBaoNamespaceHeaderInterceptor`（含 `/v1/sys/*` 排除規則）、`SpringVaultOpenBaoNamespaceClient` 與 `InMemoryTenantNamespaceProvisionerAdapter`。
3. **Phase 3（租戶管理 API、JPA 與舊資料雙讀）**：實作 `TenantVaultController`、`KeyCatalogEntity` `tenant_id` 複合索引、`AuditLogEntity` 相容欄位與舊單租戶密文雙讀／批次遷移支援。
4. **Phase 4（安全與遷移驗證）**：依 [saas-multi-tenancy-test-scenarios.md](../../testing/saas-multi-tenancy-test-scenarios.md) 完成跨租戶滲透隔離測試、舊雜湊鏈不斷鏈回歸測試與 OpenBao 2.6.6 實機端對端測試。
