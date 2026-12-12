# KMS Module JPA 持久化與 Entity 設計文件

> **架構總覽**：[kms-module-architecture.md](../architecture/kms-module-architecture.md)  
> **模組關係全景**：[module-relationships.md](../architecture/module-relationships.md)  
> **技術基準**：Spring Boot 4.1.0 + Spring Data JPA（Jakarta Persistence 3.2 / Hibernate ORM 7）+ OpenBao（主力引擎）。

---

## 1. 設計紅線：什麼絕不落 DB，什麼適合落 DB？

在以 **OpenBao** 作為主力安全引擎的前提下，JPA 持久化的定位為**「可選配（Optional）的非機密目錄與稽核擴充」**，嚴格遵守以下安全邊界：

| 資料類型 | 是否落地 DB Entity | 原因與安全邊界 |
| :--- | :---: | :--- |
| **01. 保險箱狀態、Shamir 分片、Root Key、Root Token** | **❌ 嚴禁落 DB** | 100% 由 OpenBao 自行保管；若落 DB 將直接破壞保險箱安全邊界。 |
| **02~06. 對稱金鑰明文、私鑰明文、DEK 明文** | **❌ 嚴禁落 DB** | 密碼學金鑰材料永遠留於 OpenBao / HSM 內部，不可寫入業務資料庫。 |
| **02. 金鑰中繼資料目錄（`KeyCatalogEntity`）** | **✅ 推薦選配落地** | 彌補 OpenBao `LIST /transit/keys` 缺乏分頁、多條件過濾與跨後端（OpenBao / GCP / HSM）路由索引之不足，並作為未來升級獨立 KMS 微服務的治理查詢底座。 |
| **08. 操作稽核紀錄（`KmsAuditEventEntity`）** | **✅ 推薦選配落地** | 保存全模組脫敏白名單操作紀錄（涵蓋命中本地 DEK / 公鑰快取事件）與防竄改雜湊鏈（Hash Chain）。 |

---

## 2. 六角形架構與命名規範對齊（[AGENTS.md](../../../.agents/AGENTS.md)）

1. **Entity 命名規範（3-10）**：持久化實體一律以 `Entity` 結尾（`KeyCatalogEntity`、`KmsAuditEventEntity`），禁止使用 `JpaEntity` 後綴。
2. **套件隔離規範**：
   * `infrastructure/persistence/key/entity/KeyCatalogEntity`
   * `infrastructure/persistence/key/repository/KeyCatalogJpaRepository`
   * `infrastructure/persistence/audit/entity/KmsAuditEventEntity`（模組 08 實作）
   * `infrastructure/persistence/audit/repository/KmsAuditEventJpaRepository`（模組 08 實作）
   * `infrastructure/adapter/JpaKeyCatalogRepositoryAdapter`（實作 `KeyCatalogRepositoryPort`）
   * `infrastructure/adapter/NoopKeyCatalogRepositoryAdapter`（未啟用 JPA 時之零依賴預設實作）
3. **Port 契約純粹性**：`KeyCatalogRepositoryPort`（位於 `application/port/out/key/`）僅收發 `application/shared/dto/provider/KeyCatalogRecord`，**嚴禁在 Port 簽章出現 `KeyCatalogEntity` 或任何 Jakarta Persistence 註解**。
4. **選配開關（不綁死輕量 SDK 宿主）**：
   * 透過 `kms.persistence.jpa.enabled` 控制（預設 `false`）。
   * 未啟用時自動裝配 `NoopKeyCatalogRepositoryAdapter`，宿主完全不需建立資料表即可當輕量 SDK 使用。
   * 啟用時由 `config/KmsJpaAutoConfiguration` 自動掃描並註冊 JPA Repository 與 `JpaKeyCatalogRepositoryAdapter`。

---

## 3. Entity 與資料表規格設計

```mermaid
erDiagram
    KMS_KEY_CATALOG {
        varchar key_ref PK "正規化邏輯金鑰路徑 (512)"
        varchar purpose "金鑰用途 (ENCRYPT_DECRYPT/SIGN/...)"
        varchar algorithm "金鑰演算法 (AES_256_GCM/ED25519/...)"
        varchar protection_level "保護等級 (SOFTWARE/HSM/EXTERNAL)"
        varchar provider_id "後端引擎識別 (openbao/in-memory/gcp-kms)"
        int latest_version "目前最新版本號"
        int min_decryption_version "最低允許解密版本號"
        int min_encryption_version "最低允許加密版本號"
        int min_available_version "最低保留可用版本號"
        boolean deletion_allowed "是否允許刪除"
        boolean imported "是否為 BYOK 匯入"
        bigint created_at_ms "建立時間 (UTC Epoch ms)"
        bigint updated_at_ms "最後同步時間 (UTC Epoch ms)"
    }

    KMS_AUDIT_EVENTS {
        bigint id PK "自增序號 (雜湊鏈順序依據)"
        varchar event_id UK "UUID 事件識別碼"
        varchar category "ADMIN_ACTIVITY / DATA_ACCESS"
        varchar operation "操作名稱 (例: barrier.seal, key.rotate)"
        varchar key_ref "邏輯金鑰路徑 (可為 NULL)"
        int key_version "版本號 (可為 NULL)"
        varchar provider_id "引擎識別"
        boolean cache_hit "是否命中本地快取"
        varchar outcome "SUCCESS / FAILURE"
        varchar error_code "標準錯誤碼 (可為 NULL)"
        bigint duration_ms "耗時 (ms)"
        bigint timestamp_ms "發生時間 (UTC Epoch ms)"
        varchar prev_hash "前一筆雜湊 (64 hex)"
        varchar entry_hash "本筆雜湊 (64 hex)"
    }
```

### 3.1 `KeyCatalogEntity`（資料表：`kms_key_catalog` — 模組 02 實作）

* **職責**：索引所有已建立或匯入之邏輯金鑰中繼資料，提供依 `purpose`、`providerId`、`keyRef` 前綴高速檢索，並於多後端並存時作為路由依據。
* **索引規劃**：
  * `PRIMARY KEY (key_ref)`
  * `idx_kms_key_catalog_provider (provider_id)`
  * `idx_kms_key_catalog_purpose (purpose)`

```sql
CREATE TABLE IF NOT EXISTS kms_key_catalog (
    key_ref                VARCHAR(512) PRIMARY KEY,
    purpose                VARCHAR(32)  NOT NULL,
    algorithm              VARCHAR(64)  NOT NULL,
    protection_level       VARCHAR(32)  NOT NULL,
    provider_id            VARCHAR(64)  NOT NULL,
    latest_version         INTEGER      NOT NULL,
    min_decryption_version INTEGER      NOT NULL,
    min_encryption_version INTEGER      NOT NULL,
    min_available_version  INTEGER      NOT NULL,
    deletion_allowed       BOOLEAN      NOT NULL,
    imported               BOOLEAN      NOT NULL,
    created_at_ms          BIGINT       NOT NULL,
    updated_at_ms          BIGINT       NOT NULL
);
```

### 3.2 `KmsAuditEventEntity`（資料表：`kms_audit_events` — 模組 08 實作）

* **職責**：持久化所有 01~06 模組的脫敏操作稽核事件，支援依時間區間、`keyRef`、`operation`、`outcome` 查詢，並透過 `prev_hash` / `entry_hash` 驗證歷史紀錄完整性。
* **索引規劃**：
  * `PRIMARY KEY (id)`（自增序號確保雜湊鏈嚴格線性順序）
  * `UNIQUE KEY uk_kms_audit_event_id (event_id)`
  * `idx_kms_audit_key_time (key_ref, timestamp_ms)`
  * `idx_kms_audit_operation_time (operation, timestamp_ms)`

---

## 4. 雙寫一致性與 Source of Truth 原則

同時存在 OpenBao 與 JPA 目錄表時，必須嚴格遵守以下一致化規則：

1. **單一真相來源（Source of Truth）**：
   * **金鑰材料與真實版本狀態** → 一律以 **OpenBao（或底層引擎）** 為準。
   * **目錄查詢與跨後端路由索引** → 由 `KeyCatalogEntity` 承擔。
2. **寫入順序**：
   * `createKey`、`rotateKey`、`updateKeyConfig`、`trimKeyVersions`、`importKeyVersion`：先呼叫 `KeyLifecycleProviderPort`（OpenBao）成功取得最新狀態後，再 `upsert` 同步寫入 `KeyCatalogRepositoryPort`。
   * `purgeKey`：先呼叫 `KeyLifecycleProviderPort.purgeKey` 成功後，再從 `KeyCatalogRepositoryPort` 刪除對應目錄列。
3. **查詢回補同步（Read-Through Sync）**：
   * 查詢單一金鑰（`GetKeyMaterialUseCase`）時直接讀取 OpenBao 最新狀態；若發現底層有外部變更（例如維運人員直接透過 OpenBao CLI 輪換），可同步回補目錄，避免永久漂移。
