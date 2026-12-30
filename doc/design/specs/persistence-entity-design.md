# KMS Module JPA 持久化與 Entity 設計文件

> **架構總覽**：[kms-module-architecture.md](../architecture/kms-module-architecture.md) ｜ **Port ➔ Adapter 追蹤**：[port-to-adapter-traceability.md](../architecture/port-to-adapter-traceability.md) ｜ **稽核 EDA 設計**：[audit-eda-design.md](./audit-eda-design.md)  
> **技術基準**：Java 21 + Spring Boot 4.1.0 + Spring Data JPA（Jakarta Persistence 3.2 / Hibernate ORM 7）+ MySQL 8 / H2 + OpenBao 2.6.6。

---

## 1. 設計定位與安全紅線

在以 **OpenBao** 作為主力密碼學引擎的架構下，關聯式資料庫（MySQL 8 / H2）與 JPA Entity 的定位為**「選配的非機密治理目錄與防竄改稽核底座」**，而非金鑰儲存保險庫。設計上嚴格遵守以下安全邊界與架構原則：

### 1.1 什麼絕不落 DB，什麼適合落 DB？

| 資料類別 | 是否落地 DB Entity | 對應實體／資料表 | 安全邊界與設計理由 |
| :--- | :---: | :--- | :--- |
| **01. 保險箱狀態、Shamir 分片、Root Key、Root Token** | **❌ 嚴禁落 DB** | 無 | 100% 由 OpenBao Barrier 與 Raft 儲存自行保管；落地業務資料庫將直接擊穿保險箱安全邊界。 |
| **02～06. 對稱金鑰材料、非對稱私鑰、DEK、BYOK 原始材料** | **❌ 嚴禁落 DB** | 無 | 密碼學金鑰材料永不離開 OpenBao / HSM（DEK 僅以 `SecretBytes` 暫存於自動清零記憶體快取）。 |
| **03～06. 業務原始明文、密文與簽章訊息本體** | **❌ 嚴禁落 DB** | 無 | KMS 僅提供無狀態密碼學運算服務，不持有亦不記錄任何業務明文或密文內容。 |
| **02. 非機密金鑰中繼資料目錄** | **✅ 推薦落地** | `KeyCatalogEntity`<br>（`kms_key_catalog`） | 彌補 OpenBao `LIST /transit/keys` 缺乏多條件查詢（依用途、前綴、後端引擎篩選）之不足，作為跨後端治理與盤點索引。 |
| **08. 白名單脫敏稽核與 SHA-256 防竄改雜湊鏈** | **✅ 推薦落地** | `AuditLogEntity`<br>（`kms_audit_log`） | 跨服務重啟持久化全模組操作紀錄（含本地快取命中事件），並支援對資料庫紀錄逐筆重算 SHA-256 偵測任何 SQL 竄改或刪行。 |

### 1.2 Entity 核心設計紀律（對齊 [AGENTS.md](../../../.agents/AGENTS.md)）

1. **命名規範（3-10）**：持久化實體一律採 `N + Entity` 結尾（`KeyCatalogEntity`、`AuditLogEntity`），禁止使用 `JpaEntity` 等技術後綴。
2. **零 Lombok 與封裝保護**：Entity 類別嚴禁使用 `@Data`／`@Setter`／`@Getter`；只提供受保護無參數建構子（供 Hibernate 反射）與明確業務語意之建構子／更新方法，防止任意欄位遭意外覆寫。
3. **兩表刻意不設外鍵（No Foreign Key）**：`kms_audit_log.key_ref` 與 `kms_key_catalog.key_ref` 僅為邏輯參照，**刻意不建立 DB Foreign Key**：
   * 原因一：模組 01（`barrier.*`）、模組 06（`random.generate`）、模組 07（`routing.*`）等操作無對應業務金鑰，`key_ref` 為 `NULL`。
   * 原因二：當業務金鑰執行不可逆清除（`purgeKey`）並自 `kms_key_catalog` 移除時，該金鑰過往所有的歷史稽核紀錄**必須永久留存於 `kms_audit_log`**，絕不可級聯刪除或受外鍵阻擋。
4. **Port 契約純粹性**：`application/` 層之 `KeyCatalogRepositoryPort` 與 `AuditTrailRepositoryPort` 僅收發純 Java `record`（`KeyCatalogRecord`、`AuditEventRecord`、`AuditChainEntryRecord`），**嚴禁出現 `KeyCatalogEntity`、`AuditLogEntity` 或任何 `jakarta.persistence.*` 匯入**。

---

## 2. 六角形架構分層與自動裝配切換

### 2.1 分層與資料流向

```mermaid
flowchart TB
    subgraph App["Application Layer（100% Pure Java）"]
        KCS["KeyLifecycleCommandService<br/>(模組 02 建鑰 / 輪換 / 策略 / 清除)"]
        ACS["AuditCommandService<br/>(模組 08 同步上鏈 + EDA 發布)"]
        AQS["AuditQueryService<br/>(模組 08 查詢 / 驗鏈 / 指標)"]
        KCP["KeyCatalogRepositoryPort<br/>(Outbound Port)"]
        ATP["AuditTrailRepositoryPort<br/>(Outbound Port)"]
    end

    subgraph Config["Configuration Layer"]
        JpaCfg["KmsJpaAutoConfiguration<br/>kms.persistence.jpa.enabled = true"]
        BaseCfg["KmsAutoConfiguration<br/>Fallback Defaults"]
    end

    subgraph InfraJpa["Infrastructure Layer — JPA 模式（MySQL 8 / H2）"]
        JpaKA["JpaKeyCatalogRepositoryAdapter"]
        JpaAA["JpaAuditTrailRepositoryAdapter<br/>(ReentrantLock + 續鏈 + 雙軌過濾)"]
        KRepo["KeyCatalogJpaRepository"]
        ARepo["AuditLogJpaRepository"]
        KEnt["KeyCatalogEntity<br/>Table: kms_key_catalog"]
        AEnt["AuditLogEntity<br/>Table: kms_audit_log"]
    end

    subgraph InfraFallback["Infrastructure Layer — 零依賴 Fallback 模式"]
        NoopKA["NoopKeyCatalogRepositoryAdapter<br/>(No-Op 空實作)"]
        MemAA["HashChainAuditTrailRepositoryAdapter<br/>(記憶體環形佇列 + 選配 JSONL)"]
    end

    KCS --> KCP
    ACS --> ATP
    AQS --> ATP

    JpaCfg -.註冊.-> JpaKA
    JpaCfg -.註冊.-> JpaAA
    BaseCfg -.ConditionalOnMissingBean.-> NoopKA
    BaseCfg -.ConditionalOnMissingBean.-> MemAA

    KCP --> JpaKA --> KRepo --> KEnt
    ATP --> JpaAA --> ARepo --> AEnt
    KCP -.disabled.-> NoopKA
    ATP -.disabled.-> MemAA
```

### 2.2 元件與原始碼總覽

| 層級 | 元件名稱 | 角色與職責 | 原始碼連結 |
| :--- | :--- | :--- | :--- |
| **Application Port** | `KeyCatalogRepositoryPort` | 金鑰非機密目錄持久化 Outbound Port | [KeyCatalogRepositoryPort.java](../../../src/main/java/com/kms/module/application/port/out/key/KeyCatalogRepositoryPort.java) |
| **Application Port** | `AuditTrailRepositoryPort` | 防竄改稽核雜湊鏈持久化 Outbound Port | [AuditTrailRepositoryPort.java](../../../src/main/java/com/kms/module/application/port/out/audit/AuditTrailRepositoryPort.java) |
| **Configuration** | `KmsJpaAutoConfiguration` | 條件式啟用 `@EntityScan`、`@EnableJpaRepositories` 並優先於 `KmsAutoConfiguration` 註冊 JPA Adapters | [KmsJpaAutoConfiguration.java](../../../src/main/java/com/kms/module/config/KmsJpaAutoConfiguration.java) |
| **Outbound Adapter** | `JpaKeyCatalogRepositoryAdapter` | 負責 `KeyCatalogRecord` ↔ `KeyCatalogEntity` 轉換與 Upsert／查詢／刪除 | [JpaKeyCatalogRepositoryAdapter.java](../../../src/main/java/com/kms/module/infrastructure/adapter/key/JpaKeyCatalogRepositoryAdapter.java) |
| **Outbound Adapter** | `NoopKeyCatalogRepositoryAdapter` | 未啟用 JPA 時之零依賴空實作（不寫入、不需資料表） | [NoopKeyCatalogRepositoryAdapter.java](../../../src/main/java/com/kms/module/infrastructure/adapter/key/NoopKeyCatalogRepositoryAdapter.java) |
| **Outbound Adapter** | `JpaAuditTrailRepositoryAdapter` | 負責 `AuditEventRecord` ↔ `AuditLogEntity` 轉換、SHA-256 跨重啟續鏈、雙軌分流與 SQL 防竄改驗鏈 | [JpaAuditTrailRepositoryAdapter.java](../../../src/main/java/com/kms/module/infrastructure/adapter/audit/JpaAuditTrailRepositoryAdapter.java) |
| **Outbound Adapter** | `HashChainAuditTrailRepositoryAdapter` | 未啟用 JPA 時之記憶體＋選配 JSONL 雜湊鏈 Fallback 實作 | [HashChainAuditTrailRepositoryAdapter.java](../../../src/main/java/com/kms/module/infrastructure/adapter/audit/HashChainAuditTrailRepositoryAdapter.java) |
| **Spring Data Repo** | `KeyCatalogJpaRepository` | `kms_key_catalog` 之 Spring Data JPA Repository（前綴、用途、全量升冪查詢） | [KeyCatalogJpaRepository.java](../../../src/main/java/com/kms/module/infrastructure/persistence/key/repository/KeyCatalogJpaRepository.java) |
| **Spring Data Repo** | `AuditLogJpaRepository` | `kms_audit_log` 之 Spring Data JPA Repository（依 `sequence_number` 升冪查詢全鏈） | [AuditLogJpaRepository.java](../../../src/main/java/com/kms/module/infrastructure/persistence/audit/repository/AuditLogJpaRepository.java) |
| **Persistence Entity** | `KeyCatalogEntity` | 對應 `kms_key_catalog`（13 欄位、可局部同步更新） | [KeyCatalogEntity.java](../../../src/main/java/com/kms/module/infrastructure/persistence/key/entity/KeyCatalogEntity.java) |
| **Persistence Entity** | `AuditLogEntity` | 對應 `kms_audit_log`（14 欄位、嚴格 Append-Only `updatable = false`） | [AuditLogEntity.java](../../../src/main/java/com/kms/module/infrastructure/persistence/audit/entity/AuditLogEntity.java) |

### 2.3 自動裝配優先順序與開關語意

* **`KmsProperties` 程式層預設值**：`kms.persistence.jpa.enabled = false`（方便其他專案將本模組當作輕量無資料庫 SDK 引入時不強迫配置 DataSource）。
* **`application.yml` 獨立服務預設值**：本服務獨立啟動時預設透過 `kms.persistence.jpa.enabled: ${KMS_JPA_ENABLED:true}` 啟用 MySQL 8 JPA 持久化。
* **裝配順序**：`KmsJpaAutoConfiguration` 標註 `@AutoConfiguration(before = KmsAutoConfiguration.class)`，當條件 `kms.persistence.jpa.enabled=true` 且 Classpath 存在 `EntityManagerFactory` 與 `JpaRepository` 時搶先註冊兩組 JPA Adapter，使 `KmsAutoConfiguration` 內的 `@ConditionalOnMissingBean` 自動退讓。

---

## 3. 實體關聯圖（ER Diagram）

```mermaid
erDiagram
    KMS_KEY_CATALOG {
        varchar(512) key_ref PK "正規化邏輯金鑰路徑（如 keys/orders-payment-kek）"
        varchar(32)  purpose "單一用途（ENCRYPT_DECRYPT / ASYMMETRIC_SIGN / ASYMMETRIC_DECRYPT / MAC）"
        varchar(64)  algorithm "加密演算法（AES_256_GCM / ED25519 / HMAC_SHA256 ...）"
        varchar(32)  protection_level "保護等級（SOFTWARE / HSM / EXTERNAL）"
        varchar(64)  provider_id "底層引擎識別（openbao / in-memory）"
        int          latest_version "目前最新金鑰版本號（>= 1）"
        int          min_decryption_version "最低允許解密／驗章／MAC 版本門檻"
        int          min_encryption_version "最低允許加密版本門檻（0 表示未設限）"
        int          min_available_version "最低實體保留版本號（低於此值已裁剪）"
        boolean      deletion_allowed "刪除保護開關（預設 false）"
        boolean      imported "是否為企業外部 BYOK 匯入"
        bigint       created_at_ms "目錄首次建立時間（UTC Epoch ms）"
        bigint       updated_at_ms "最後中繼資料同步時間（UTC Epoch ms）"
    }

    KMS_AUDIT_LOG {
        varchar(64)  event_id PK "稽核事件全域唯一 UUID（updatable=false）"
        bigint       sequence_number "雜湊鏈單調遞增序號（自 1 起跳，updatable=false）"
        varchar(32)  category "雙軌分類（ADMIN_ACTIVITY / DATA_ACCESS）"
        varchar(128) operation "KMS 操作代號（如 key.create、envelope.seal）"
        varchar(512) key_ref "關聯邏輯金鑰路徑（非金鑰操作為 NULL，不設 FK）"
        int          key_version "實際運算金鑰版本號（失敗或無版本操作為 NULL）"
        varchar(64)  provider_id "執行引擎識別（openbao / in-memory，可為 NULL）"
        boolean      cache_hit "是否命中本地 Caffeine DEK／公鑰快取"
        varchar(16)  outcome "執行結果（SUCCESS / FAILURE）"
        varchar(64)  error_code "失敗時 KMS 標準錯誤碼（成功為 NULL）"
        bigint       duration_ms "操作端對端耗時（毫秒）"
        bigint       timestamp_ms "事件發生時間（UTC Epoch ms）"
        varchar(64)  prev_hash "前一筆 SHA-256 64 字元小寫 hex（創世為 64 個 0）"
        varchar(64)  entry_hash "本筆 SHA-256 64 字元小寫 hex（防竄改指紋）"
    }

    KMS_KEY_CATALOG ||..o{ KMS_AUDIT_LOG : "logical key_ref (no FK, preserved after purge)"
```

---

## 4. `KeyCatalogEntity` 詳解（資料表：`kms_key_catalog`）

* **實體原始碼**：[KeyCatalogEntity.java](../../../src/main/java/com/kms/module/infrastructure/persistence/key/entity/KeyCatalogEntity.java)
* **儲存庫介面**：[KeyCatalogJpaRepository.java](../../../src/main/java/com/kms/module/infrastructure/persistence/key/repository/KeyCatalogJpaRepository.java)
* **轉接適配器**：[JpaKeyCatalogRepositoryAdapter.java](../../../src/main/java/com/kms/module/infrastructure/adapter/key/JpaKeyCatalogRepositoryAdapter.java)

### 4.1 設計目的與業務場景

1. **補足底層引擎盤點能力**：OpenBao Transit 原生 `LIST /v1/transit/keys` 僅回傳金鑰名稱陣列，無法依 `purpose`（如列出全部簽章金鑰）、`provider_id`（跨引擎盤點）或保護等級直接查詢；`kms_key_catalog` 提供低延遲關聯式索引。
2. **多後端與遷移治理底座**：搭配模組 07 多後端路由時，可清楚記錄每把金鑰所屬的 `provider_id`、`protection_level` 與版本策略，供後續合規盤點或批次輪換排程使用。
3. **非機密零洩漏保證**：僅保存規格與策略摘要，即使資料庫備份檔外流亦不包含任何可還原密文或偽造簽章之密碼學材料。

### 4.2 完整欄位資料字典（13 欄位）

| # | Java 屬性 | DB 欄位名 | 型別／長度 | Nullable | 可變性 | 合法值／範例 | 業務用途說明 |
| :-: | :--- | :--- | :--- | :---: | :---: | :--- | :--- |
| 1 | `keyRef` | `key_ref` | `VARCHAR(512)` | `NOT NULL` | **PK / 不可變** | `keys/orders-payment-kek` | 主鍵：經 `KeyRef.canonicalKeyPath()` 正規化之邏輯金鑰路徑。 |
| 2 | `purpose` | `purpose` | `VARCHAR(32)` | `NOT NULL` | **不可變** | `ENCRYPT_DECRYPT`、`ASYMMETRIC_SIGN`、`ASYMMETRIC_DECRYPT`、`MAC` | 嚴守單一用途原則，建立後永不變更。 |
| 3 | `algorithm` | `algorithm` | `VARCHAR(64)` | `NOT NULL` | **不可變** | `AES_256_GCM`、`CHACHA20_POLY1305`、`ED25519`、`ECDSA_P256`、`RSA_PSS_2048`、`RSA_OAEP_2048`、`HMAC_SHA256` 等 | 金鑰加密演算法識別，建立後不可異動。 |
| 4 | `protectionLevel` | `protection_level` | `VARCHAR(32)` | `NOT NULL` | **不可變** | `SOFTWARE`、`HSM`、`EXTERNAL` | 金鑰保護等級標記。 |
| 5 | `providerId` | `provider_id` | `VARCHAR(64)` | `NOT NULL` | **不可變** | `openbao`、`in-memory` | 鑄造並託管該金鑰的底層密碼學引擎識別代號。 |
| 6 | `latestVersion` | `latest_version` | `INT` | `NOT NULL` | **可同步更新** | `1`, `2`, `3` ... | 最新版本號，隨 `rotateKey` 或 BYOK `importKeyVersion` 單調遞增。 |
| 7 | `minDecryptionVersion` | `min_decryption_version` | `INT` | `NOT NULL` | **可同步更新** | `1`, `2` ... | 最低允許解密／簽驗／MAC 版本門檻；低於此門檻之舊版視為軟停用。 |
| 8 | `minEncryptionVersion` | `min_encryption_version` | `INT` | `NOT NULL` | **可同步更新** | `0`（未設限）或 `>= 1` | 最低允許加密版本門檻。 |
| 9 | `minAvailableVersion` | `min_available_version` | `INT` | `NOT NULL` | **可同步更新** | `0`, `1`, `2` ... | 最低實體保留版本號；低於此門檻之舊金鑰材料皆已裁剪抹除。 |
| 10 | `deletionAllowed` | `deletion_allowed` | `BOOLEAN` | `NOT NULL` | **可同步更新** | `false`（預設）/ `true` | 刪除保護開關；須明確設為 `true` 方可執行 `purgeKey`。 |
| 11 | `imported` | `imported` | `BOOLEAN` | `NOT NULL` | **不可變** | `false`（KMS 原生）/ `true`（BYOK） | 標示是否為企業外部匯入（RFC 5649 AES-KWP BYOK）之金鑰。 |
| 12 | `createdAtMs` | `created_at_ms` | `BIGINT` | `NOT NULL` | **不可變** | `1798632793889` | 目錄首次建立時間戳（UTC Epoch 毫秒），後續 `upsert` 保留初值不覆寫。 |
| 13 | `updatedAtMs` | `updated_at_ms` | `BIGINT` | `NOT NULL` | **可同步更新** | `1798632805120` | 最近一次生命週期中繼資料同步時間戳（UTC Epoch 毫秒）。 |

### 4.3 索引與查詢設計

| 索引名稱 | 欄位 | 類型 | 對應 Repository 方法與查詢情境 |
| :--- | :--- | :---: | :--- |
| `PRIMARY` | `key_ref` | Primary Key | `findById(keyRef)`、`findAllByOrderByKeyRefAsc()`、`findByKeyRefStartingWithOrderByKeyRefAsc(prefix)`（最左前綴 `LIKE 'prefix%'` 走主鍵範圍掃描）。 |
| `idx_kms_key_catalog_provider` | `provider_id` | Secondary Index | 依後端引擎盤點金鑰（例：篩選所有託管於 `openbao` 之金鑰）。 |
| `idx_kms_key_catalog_purpose` | `purpose` | Secondary Index | `findByPurposeOrderByKeyRefAsc(purpose)`（例：盤點全系統 `ASYMMETRIC_SIGN` 簽章金鑰）。 |

### 4.4 封裝更新與單一真相來源（Source of Truth）

* **不可變欄位保護**：`KeyCatalogEntity` 不暴露任何單欄位 Setter，更新既有紀錄時由 `JpaKeyCatalogRepositoryAdapter.upsert(...)` 呼叫語意方法：
  ```java
  entity.syncMutableMetadata(
          latestVersion,
          minDecryptionVersion,
          minEncryptionVersion,
          minAvailableVersion,
          deletionAllowed,
          updatedAtMs
  );
  ```
  確保 `keyRef`、`purpose`、`algorithm`、`protectionLevel`、`providerId`、`imported` 與原始 `createdAtMs` 在任何更新流程下絕不被竄改或覆蓋。
* **與底層引擎（OpenBao）之同步策略**：
  * **Source of Truth**：真實金鑰材料、版本策略與存在性**一律以底層引擎（OpenBao / In-Memory）為唯一真相來源**。
  * **寫入同步時機**（由 [KeyLifecycleCommandService.java](../../../src/main/java/com/kms/module/application/service/key/KeyLifecycleCommandService.java) 驅動）：

| 模組 02 寫入操作 | 執行順序 | 目錄動作 |
| :--- | :--- | :--- |
| `createKey` | 先呼叫底層引擎建立成功 ➔ 再同步目錄 | `upsert`（新增紀錄，寫入 `createdAtMs`） |
| `rotateKey` | 先呼叫底層引擎輪換成功 ➔ 再同步目錄 ➔ 失效本地快取 | `upsert`（透過 `syncMutableMetadata` 更新 `latestVersion` 與 `updatedAtMs`） |
| `updateKeyVersionPolicy` | 先更新底層版本門檻 ➔ 再同步目錄 ➔ 失效本地快取 | `upsert`（更新 `minDecryptionVersion`、`minEncryptionVersion`） |
| `updateKeyDeletionProtection` | 先更新底層刪除保護開關 ➔ 再同步目錄 ➔ 失效本地快取 | `upsert`（更新 `deletionAllowed`） |
| `trimKeyVersions` | 先裁剪底層舊版本 ➔ 再同步目錄 ➔ 失效本地快取 | `upsert`（更新 `minAvailableVersion`） |
| `importKeyVersion` (BYOK) | 先匯入底層引擎 ➔ 再同步目錄 ➔ 失效本地快取 ➔ `finally` 清零明文 | `upsert`（首次建錄設 `imported=true`；匯入新版更新 `latestVersion`） |
| `purgeKey` | 先清除底層整把金鑰 ➔ 再刪除目錄列 ➔ `finally` 失效本地快取 | `deleteByKeyRef`（僅刪除目錄列；`kms_audit_log` 歷史稽核完整保留） |

> [!NOTE]
> 模組 02 的單一查詢（`GetKeyMaterialUseCase`）與金鑰清單查詢（`ListKeyMaterialsUseCase`）目前於 [KeyLifecycleQueryService.java](../../../src/main/java/com/kms/module/application/service/key/KeyLifecycleQueryService.java) 直接向 `KeyLifecycleProviderPort` 讀取即時狀態，以確保與 OpenBao 即時一致；`KeyCatalogRepositoryPort` 則提供應用層或管理擴充元件進行快速條件檢索（`findByKeyRef`、`findByPrefix`、`findByPurpose`）。

### 4.5 MySQL 8 參考 DDL

```sql
CREATE TABLE IF NOT EXISTS kms_key_catalog (
    key_ref                VARCHAR(512) NOT NULL,
    purpose                VARCHAR(32)  NOT NULL,
    algorithm              VARCHAR(64)  NOT NULL,
    protection_level       VARCHAR(32)  NOT NULL,
    provider_id            VARCHAR(64)  NOT NULL,
    latest_version         INT          NOT NULL,
    min_decryption_version INT          NOT NULL,
    min_encryption_version INT          NOT NULL,
    min_available_version  INT          NOT NULL,
    deletion_allowed       BIT(1)       NOT NULL,
    imported               BIT(1)       NOT NULL,
    created_at_ms          BIGINT       NOT NULL,
    updated_at_ms          BIGINT       NOT NULL,
    PRIMARY KEY (key_ref),
    KEY idx_kms_key_catalog_provider (provider_id),
    KEY idx_kms_key_catalog_purpose (purpose)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
```

---

## 5. `AuditLogEntity` 詳解（資料表：`kms_audit_log`）

* **實體原始碼**：[AuditLogEntity.java](../../../src/main/java/com/kms/module/infrastructure/persistence/audit/entity/AuditLogEntity.java)
* **儲存庫介面**：[AuditLogJpaRepository.java](../../../src/main/java/com/kms/module/infrastructure/persistence/audit/repository/AuditLogJpaRepository.java)
* **轉接適配器**：[JpaAuditTrailRepositoryAdapter.java](../../../src/main/java/com/kms/module/infrastructure/adapter/audit/JpaAuditTrailRepositoryAdapter.java)
* **雜湊鏈序列化器**：[CanonicalAuditJsonSerializer.java](../../../src/main/java/com/kms/module/infrastructure/audit/CanonicalAuditJsonSerializer.java)

### 5.1 設計目的與業務場景

1. **防竄改稽核證據鏈（Tamper-Evident Audit Trail）**：每筆紀錄透過 `prev_hash` 與 `entry_hash` 串成單向 SHA-256 雜湊鏈；即使攻擊者或內部高權限人員直接登入 MySQL 以 SQL 修改任一欄位或刪除中間列，呼叫 `GET /api/v1/kms/audit/verify` 時會立即重算全鏈並回報 `valid = false` 與 `firstBrokenSequence`。
2. **補齊本地快取稽核盲區**：模組 04（本地 Caffeine DEK 快取）與模組 05（本地公鑰快取）命中時不會呼叫 OpenBao，OpenBao 本身的 Audit Device 無法得知這些本地存取；`AuditLogEntity` 透過 `cache_hit = true` 完整記錄每一次本地快取存取，同時支援計算本地快取命中率指標。
3. **跨重啟無縫續鏈與指標回填**：服務重啟後，首次寫入或查詢前自動自 `kms_audit_log` 載入最新 `sequence_number` 與 `entry_hash` 續接雜湊鏈，並同步重建記憶體營運指標（總操作數、成敗分佈、快取命中率與錯誤碼統計）。

### 5.2 完整欄位資料字典（14 欄位，全數 `updatable = false`）

| # | Java 屬性 | DB 欄位名 | 型別／長度 | Nullable | 可變性 | 合法值／範例 | 業務用途說明 |
| :-: | :--- | :--- | :--- | :---: | :---: | :--- | :--- |
| 1 | `eventId` | `event_id` | `VARCHAR(64)` | `NOT NULL` | **PK / 不可修改** | `7fd7d905-5003-4e6f-8904-320bf03cfbf2` | 主鍵：單筆稽核事件之全域唯一 UUID，同時作為外部 SIEM／日誌關聯追蹤鍵。 |
| 2 | `sequenceNumber` | `sequence_number` | `BIGINT` | `NOT NULL` | **不可修改** | `1`, `2`, `3` ... | 雜湊鏈嚴格單調遞增序號（自 `1` 起跳），供連續性檢查與防刪行偵測。 |
| 3 | `category` | `category` | `VARCHAR(32)` | `NOT NULL` | **不可修改** | `ADMIN_ACTIVITY`、`DATA_ACCESS` | 雙軌稽核分類（高風險管理行為 vs 業務資料加解密／簽驗存取）。 |
| 4 | `operation` | `operation` | `VARCHAR(128)` | `NOT NULL` | **不可修改** | `barrier.unseal`、`key.rotate`、`envelope.seal`、`asymmetric.verify` 等 | 標準化 KMS 操作代號。 |
| 5 | `keyRef` | `key_ref` | `VARCHAR(512)` | `NULL` | **不可修改** | `keys/orders-payment-kek` 或 `NULL` | 關聯邏輯金鑰路徑；保險箱、亂數、路由查詢等非金鑰操作為 `NULL`。 |
| 6 | `keyVersion` | `key_version` | `INT` | `NULL` | **不可修改** | `1`, `2` 或 `NULL` | 實際參與運算之金鑰版本號；操作失敗、清除或無版本概念時為 `NULL`。 |
| 7 | `providerId` | `provider_id` | `VARCHAR(64)` | `NULL` | **不可修改** | `openbao`、`in-memory` | 實際執行該次操作之底層引擎識別代號。 |
| 8 | `cacheHit` | `cache_hit` | `BOOLEAN` | `NOT NULL` | **不可修改** | `true` / `false` | 是否由本地 Caffeine DEK／公鑰快取直接完成（未發送遠端 OpenBao 請求）。 |
| 9 | `outcome` | `outcome` | `VARCHAR(16)` | `NOT NULL` | **不可修改** | `SUCCESS`、`FAILURE` | 操作執行結果。 |
| 10 | `errorCode` | `error_code` | `VARCHAR(64)` | `NULL` | **不可修改** | `BARRIER_SEALED`、`INTEGRITY_CHECK_FAILED` 或 `NULL` | 失敗時對應之 `KmsErrorCode` 標準錯誤碼；成功時固定為 `NULL`。 |
| 11 | `durationMs` | `duration_ms` | `BIGINT` | `NOT NULL` | **不可修改** | `0`, `6`, `42` | 操作端對端執行耗時（毫秒，非負整數）。 |
| 12 | `timestampMs` | `timestamp_ms` | `BIGINT` | `NOT NULL` | **不可修改** | `1798632793889` | 事件發生時間戳（UTC Epoch 毫秒）。 |
| 13 | `prevHash` | `prev_hash` | `VARCHAR(64)` | `NOT NULL` | **不可修改** | 64 字元小寫 hex（第 1 筆為 64 個 `0`） | 前一筆紀錄之 `entry_hash`；創世紀錄固定為 `AuditChainEntryRecord.GENESIS_PREV_HASH`。 |
| 14 | `entryHash` | `entry_hash` | `VARCHAR(64)` | `NOT NULL` | **不可修改** | 64 字元小寫 hex | 本筆紀錄之 SHA-256 防竄改指紋。 |

### 5.3 索引與查詢設計

| 索引名稱 | 欄位 | 類型 | 查詢用途 |
| :--- | :--- | :---: | :--- |
| `PRIMARY` | `event_id` | Primary Key | 依全域唯一事件 UUID 精準查找與寫入冪等識別。 |
| `idx_kms_audit_seq` | `sequence_number` | Secondary Index | `findAllByOrderBySequenceNumberAsc()`：全鏈依序驗證、啟動續鏈與倒序回傳最新事件。 |
| `idx_kms_audit_key_ref` | `key_ref` | Secondary Index | 依特定邏輯金鑰路徑追蹤歷史存取與變更軌跡。 |
| `idx_kms_audit_operation` | `operation` | Secondary Index | 依操作類型排查高風險行為（如 `barrier.seal`、`key.purge`、`routing.switchPrimary`）。 |

### 5.4 核心設計機制深度剖析

#### A. Append-Only 嚴格不可變性
* `AuditLogEntity` 內**全部 14 個 `@Column` 皆顯式宣告 `updatable = false`**，且類別不提供任何 Setter 或狀態異動方法。
* 在 ORM 層避免 Hibernate 產生任何 `UPDATE kms_audit_log` 語句；搭配資料庫權限最小化（見 §5.5），可從應用程式與資料庫兩端同時保證只新增、不修改、不刪除。

#### B. 為什麼主鍵是 `event_id`（UUID）而不是自增 `id`？
* `event_id` 在應用層進入 `AuditTrailRepositoryPort.append(...)` 前即由 `AuditCommandService` 產生並參與 `canonicalEventJson` 的 SHA-256 雜湊計算。
* 若使用資料庫 `AUTO_INCREMENT` 主鍵，寫入 DB 前無法取得主鍵值，會導致無法先計算確定性雜湊或跨儲存媒介（MySQL JPA、JSONL 檔案、SLF4J 日誌與外部 SIEM）無法以同一把 `event_id` 關聯同一筆事件。
* 因此設計上採 **`event_id`（UUID）為主鍵**，並由 `JpaAuditTrailRepositoryAdapter` 在 `ReentrantLock` 保護下指派嚴格連續的 **`sequence_number`** 作為雜湊鏈順序鍵。

#### C. SHA-256 雜湊鏈演算法與確定性序列化
由 [CanonicalAuditJsonSerializer.java](../../../src/main/java/com/kms/module/infrastructure/audit/CanonicalAuditJsonSerializer.java) 統一計算：

$$\text{entryHash}_n = \operatorname{hex}\!\left(\operatorname{SHA-256}\!\left(\text{prevHash}_n \,\|\, \text{"|"} \,\|\, \text{CanonicalJSON}(\text{AuditEventRecord}_n)\right)\right)$$

* 第 1 筆創世紀錄（`sequence_number = 1`）：$\text{prevHash}_1 = \text{"0000...0000"}$（64 個 `0`）。
* 後續紀錄（$n \ge 2$）：$\text{prevHash}_n = \text{entryHash}_{n-1}$。
* 序列化器強制開啟 Jackson 3 `MapperFeature.SORT_PROPERTIES_ALPHABETICALLY`，確保跨 JVM、跨重啟、以及自 DB 反序列化回 `AuditEventRecord` 重算驗鏈時 JSON 欄位順序 100% 一致。

#### D. 跨重啟續鏈與執行緒安全（`JpaAuditTrailRepositoryAdapter`）
1. **單機序列化上鏈**：`append`、`search`、`verifyChain`、`getMetricsSnapshot` 皆受同一把 `ReentrantLock` 保護，確保併發請求下不會產生交錯或重複的 `sequence_number` 與錯誤的 `prev_hash`。
2. **延遲載入續鏈（`ensureInitializedLocked`）**：服務啟動後首次存取時，以 `findAllByOrderBySequenceNumberAsc()` 掃描既有 `kms_audit_log`，對齊最新 `latestSequence` 與 `latestHash` 並同步累加營運指標。
3. **立即落盤（`saveAndFlush`）**：`append` 呼叫 `repository.saveAndFlush(entity)`，確保資料庫寫入異常（如連線中斷、磁碟滿、權限不足）於當下立即拋出，才能精準觸發 `AuditCommandService` 的 `Fail-Closed` 保護機制。

> [!WARNING]
> **多實例水平擴展提醒**：目前 `JpaAuditTrailRepositoryAdapter` 採單節點 JVM 內 `ReentrantLock` 維護 `sequence_number` 與 `latestHash`。未來若部署多副本（Multi-Replica）KMS 服務共用同一張 `kms_audit_log`，需升級為資料庫分散式鎖（如 MySQL `SELECT ... FOR UPDATE` 鎖定鏈頭指標表或獨立單寫入者稽核佇列），並對 `sequence_number` 加上 `UNIQUE` 約束，避免雙節點同時搶佔相同序號。

#### E. 雙軌寫入過濾模式（`kms.persistence.jpa.audit-persist-mode`）

為了兼顧「稽核合規完整性」與「高併發加解密時 MySQL 寫入吞吐量」，`JpaAuditTrailRepositoryAdapter` 提供三種落庫過濾模式：

| 模式值 | 寫入 `kms_audit_log` 之事件範圍 | 未落庫事件之處理方式 | 建議使用情境 |
| :--- | :--- | :--- | :--- |
| **`ALL`**（預設） | 全部 `ADMIN_ACTIVITY` 與 `DATA_ACCESS`（含快取命中） | 無 | 開發、完整測試、低～中流量高度合規環境 |
| **`ADMIN_AND_FAILURES`** | 全部 `ADMIN_ACTIVITY` ＋ 全部 `outcome = FAILURE` 失敗告警 | 仍更新記憶體指標並回傳 detached hash，**不遞增 DB `sequence_number`**，並照常由 EDA 發布至 `KMS_AUDIT` SLF4J 日誌供 ELK／SIEM 收集 | **正式高併發環境推薦**：MySQL 聚焦高風險管理與異常告警，高頻 `DATA_ACCESS` 交由日誌管線吸收 |
| **`ADMIN_ONLY`** | 僅 `ADMIN_ACTIVITY`（保險箱、金鑰生命週期、後端路由切換） | 同上（不消耗 DB 序號，確保 DB 內雜湊鏈依然 100% 連續通過 `verifyChain()`） | 極高 TPS 資料平面環境，MySQL 僅存治理變更軌跡 |

#### F. 與 EDA 日誌架構的同步／事件邊界
* [AuditCommandService.java](../../../src/main/java/com/kms/module/application/service/audit/AuditCommandService.java) 採**「先同步落庫上鏈 ➔ 後發布 EDA 事件」**兩階段設計：
  1. 同步呼叫 `AuditTrailRepositoryPort.append(event)` 寫入 `kms_audit_log`（**絕不非同步化**，守住序號連續性與 Fail-Closed）。
  2. 上鏈成功後發布 `AuditEventRecordedEvent`，由 `Slf4jAuditEventListener` 寫出結構化 `KMS_AUDIT` 日誌（詳見 [audit-eda-design.md](./audit-eda-design.md)）。

### 5.5 MySQL 8 參考 DDL 與資料庫最小權限建議

```sql
CREATE TABLE IF NOT EXISTS kms_audit_log (
    event_id        VARCHAR(64)  NOT NULL,
    sequence_number BIGINT       NOT NULL,
    category        VARCHAR(32)  NOT NULL,
    operation       VARCHAR(128) NOT NULL,
    key_ref         VARCHAR(512) NULL,
    key_version     INT          NULL,
    provider_id     VARCHAR(64)  NULL,
    cache_hit       BIT(1)       NOT NULL,
    outcome         VARCHAR(16)  NOT NULL,
    error_code      VARCHAR(64)  NULL,
    duration_ms     BIGINT       NOT NULL,
    timestamp_ms    BIGINT       NOT NULL,
    prev_hash       VARCHAR(64)  NOT NULL,
    entry_hash      VARCHAR(64)  NOT NULL,
    PRIMARY KEY (event_id),
    KEY idx_kms_audit_seq (sequence_number),
    KEY idx_kms_audit_key_ref (key_ref),
    KEY idx_kms_audit_operation (operation)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
```

> [!TIP]
> **正式環境防竄改強化（Defense in Depth）**：建議為 KMS 應用程式資料庫帳號實施表級最小權限，對 `kms_audit_log` **僅授予 `SELECT, INSERT`**，明確不授予 `UPDATE, DELETE, DROP, ALTER`：
> ```sql
> GRANT SELECT, INSERT, UPDATE, DELETE ON kms_db.kms_key_catalog TO 'kms_app'@'%';
> GRANT SELECT, INSERT                 ON kms_db.kms_audit_log   TO 'kms_app'@'%';
> ```
> 如此即使應用程式帳號憑證外洩，也無法從資料庫層竄改或刪除既有稽核雜湊鏈。

---

## 6. 組態設定與測試驗證

### 6.1 `application.yml` 關鍵持久化設定

```yaml
spring:
  datasource:
    url: ${KMS_DB_URL:jdbc:mysql://localhost:3306/kms_db?createDatabaseIfNotExist=true&useUnicode=true&characterEncoding=utf8&serverTimezone=UTC}
    driver-class-name: com.mysql.cj.jdbc.Driver
    hikari:
      pool-name: kms-mysql-pool
      maximum-pool-size: 10
      minimum-idle: 2
      connection-timeout: 5000
  jpa:
    open-in-view: false                   # 關閉 OSIV，避免交易與連線跨越 Controller 層
    hibernate:
      ddl-auto: ${KMS_JPA_DDL_AUTO:update} # 本機預設 update；正式環境建議改 validate 並搭配 Flyway/Liquibase
    properties:
      hibernate:
        jdbc:
          time_zone: UTC

kms:
  persistence:
    jpa:
      enabled: ${KMS_JPA_ENABLED:true}
      audit-persist-mode: ${KMS_JPA_AUDIT_MODE:ALL} # ALL | ADMIN_AND_FAILURES | ADMIN_ONLY
```

### 6.2 關閉 JPA（零資料庫輕量模式）

若宿主系統或本機測試不需連線 MySQL，可設定 `kms.persistence.jpa.enabled=false` 並排除 DataSource／JPA AutoConfiguration：
* `KeyCatalogRepositoryPort` 自動切換為 `NoopKeyCatalogRepositoryAdapter`。
* `AuditTrailRepositoryPort` 自動切換為 `HashChainAuditTrailRepositoryAdapter`（記憶體環形佇列，可搭配 `kms.audit.jsonl-path` 落盤防竄改 JSONL 檔）。

### 6.3 自動化整合測試覆蓋

[JpaKeyCatalogRepositoryAdapterTest.java](../../../src/test/java/com/kms/module/infrastructure/adapter/key/JpaKeyCatalogRepositoryAdapterTest.java) 使用 H2 記憶體資料庫與 `kms.persistence.jpa.enabled=true` 進行端對端驗證：
1. 驗證 `KeyCatalogRepositoryPort` 與 `AuditTrailRepositoryPort` 皆自動裝配為 JPA Adapter。
2. 驗證建鑰、前綴查詢（`findByPrefix`）、用途查詢（`findByPurpose`）、輪換（保留原始 `createdAtMs`）、版本門檻更新、刪除保護解鎖與清除（自 `kms_key_catalog` 移除）。
3. 驗證所有操作同步寫入 `kms_audit_log`、`sequence_number` 自 `1` 嚴格遞增，且 `VerifyAuditChainUseCase.verifyChain()` 全鏈驗證通過（`valid = true`、`firstBrokenSequence = null`）。

---

## 7. 未來演進規劃

1. **SaaS 多租戶擴充**（詳見 [saas-multi-tenancy-design.md](./saas-multi-tenancy-design.md)）：
   * `kms_key_catalog`：演進為複合主鍵 `(tenant_id, key_ref)`，預設舊資料歸入 `tenant_id = 'root'`。
   * `kms_audit_log`：**嚴禁對歷史紀錄執行 `UPDATE`**（否則破壞既有 SHA-256 雜湊鏈）；改以新增可空欄位 `tenant_id VARCHAR(64) NULL` 保持歷史列 `NULL` 並延續驗鏈相容性。
2. **稽核表冷熱分離與定期歸檔**：
   * 隨營運時間增長，當 `kms_audit_log` 累積至百萬筆以上時，可依 `timestamp_ms` 搭配「定期匯出加密歸檔＋記錄檢查點錨點（Checkpoint Anchor Hash）」進行分區封存，避免單次全鏈重算耗時過長。
3. **多實例水平擴展鎖機制**：
   * 多副本共享同一 MySQL 時，將 `JpaAuditTrailRepositoryAdapter` 的 JVM `ReentrantLock` 升級為資料庫鏈頭列鎖（`SELECT ... FOR UPDATE`）並於 `sequence_number` 增設 `UNIQUE` 約束。
