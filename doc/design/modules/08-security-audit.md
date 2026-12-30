# 08. 操作稽核與防竄改追蹤（Security Audit Trail）

> **功能定位**：結合 **OpenBao Server 端稽核** 與 **Java 應用側稽核** 形成「雙層稽核防線」，補齊「本地命中 DEK / 公鑰快取（未打到 OpenBao）」的追蹤盲區，同時提供脫敏保護、Fail-Closed 與 Jackson 3 Hash Chain 離線防竄改驗證。  
> **實作基準**：OpenBao Audit Device + Java `AuditHookPort` + **Jackson 3 (`tools.jackson.databind.json.JsonMapper`)** + **Micrometer**（Spring Boot 4.1.0 原生指標）。  
> **功能總覽**：[module-breakdown.md](../architecture/module-breakdown.md) ｜ **技術指南**：[tech-stack-java-springboot4-openbao.md](../architecture/tech-stack-java-springboot4-openbao.md)

---

## 1. 業務場景與解決的問題

1. **填補「本地快取命中」的稽核盲區**：
   * OpenBao Server 內建的 Audit Device 只看得到打進 OpenBao 的請求；當 Java 端命中 **Caffeine DEK 快取** 或 **本地公鑰快取** 時，OpenBao 完全不會收到請求！
   * 透過 `kms-module` 的應用層 `AuditHookPort`，每一次業務呼叫（包含 `cacheHit = true` 的本地加解密／驗章）都能被完整記錄，真正做到零盲區取證。
2. **滿足高合規需求（ISO 27001 / PCI-DSS / SOC2）**：
   * OpenBao 端與 Java 端皆支援 **Fail-Closed 模式**（稽核寫入失敗即中止敏感操作）。
   * 內建的 `JsonlAuditHook` 提供 SHA-256 **Hash Chain**，可離線驗證稽核檔是否遭人竄改或刪行。
3. **零侵入對接宿主系統觀測平台**：
   * 宿主 Spring Boot 4.1.0 系統只需註冊自訂 `@Bean AuditHookPort` 即可將稽核事件送往 Kafka、ELK、Datadog 或資料庫稽核表；並自動匯出 Micrometer 指標（延遲、快取命中率、錯誤分佈）。

---

## 2. 雙層稽核架構

```text
[ 業務系統呼叫 EnvelopePort / CryptoPort / KeyMaterialPort / BarrierPort ]
        │
        ├──▶ 層級 1：Java 應用層 AuditHookPort（涵蓋所有呼叫，含本地 DEK/公鑰快取命中！）
        │         ├── JsonlAuditHook (Jackson 3 字母排序 JSON + SHA-256 Hash Chain)
        │         └── 宿主自訂 Bean (Kafka / SIEM / Logback / Micrometer Metrics)
        │
        └──▶ 層級 2：OpenBao Server Audit Device（當請求實際到達 OpenBao 時強制記錄）
                  └── File / Syslog / Socket（內建敏感欄位 HMAC 遮罩與 Fail-Closed）
```

---

## 3. Application 介面與 Java DTO 規格

### 3.1 Outbound Port：`AuditHookPort`

```java
@FunctionalInterface
public interface AuditHookPort {
    void onOperation(KmsOperationEventDto event);
}
```

### 3.2 標準稽核事件 DTO（白名單欄位，絕不含敏感內容）

```java
public record KmsOperationEventDto(
    String eventId,                  // UUID
    AuditCategory category,          // ADMIN_ACTIVITY | DATA_ACCESS
    String operation,                // 例: "barrier.unseal", "key.rotate", "envelope.seal", "crypto.verify"
    @Nullable String keyRef,         // 邏輯路徑（非材料）
    @Nullable Integer keyVersion,
    @Nullable String providerId,     // "openbao" | "in-memory" | ...
    boolean cacheHit,                // 是否命中本地 DEK / 公鑰快取
    AuditOutcome outcome,            // SUCCESS | FAILURE
    @Nullable KmsErrorCode errorCode,
    long durationMs,
    long timestampMs                 // UTC Epoch ms
) {}
```

### 3.3 Jackson 3 雜湊鏈（Hash Chain）規格
* `JsonlAuditHook` 使用 **Spring Boot 4.1.0 內建 Jackson 3** 的 `JsonMapper.builder().configure(MapperFeature.SORT_PROPERTIES_ALPHABETICALLY, true).build()`，確保序列化輸出之 JSON 鍵值順序完全確定。
* 每筆日誌附加 `prevHash`（首筆為 64 個 `0`）與 `entryHash = hex(SHA-256(prevHash + "|" + canonicalEventJson))`。
* 提供靜態驗證工具 `AuditLogVerifier.verifyChain(Path jsonlPath)`，回報完整性結果與第一個被竄改／遺漏之行號。

---

## 4. Micrometer 指標整合（Spring Boot 4.1.0 AutoConfiguration）

當 classpath 存在 Micrometer 時，`kms-spring-boot-starter` 自動註冊以下指標（無須宿主手動設定）：
* `kms.operation.duration`（Timer，Tags：`operation`, `provider`, `outcome`, `cache_hit`）
* `kms.dek.cache.hits` / `kms.dek.cache.misses` / `kms.dek.cache.evictions`（Counter）
* `kms.openbao.errors`（Counter，Tags：`error_code`）

---

## 5. 安全規則與功能驗收情境

### 安全規則
* **零機密洩漏設計**：`AuditInterceptor` 在介面簽章上完全不接收明文、密文、`SecretBytes` 或解封分片，從架構根源杜絕日誌外洩。
* **Fail-Closed 可配置**：透過 `kms.audit.fail-closed=true`（對 `ADMIN_ACTIVITY` 預設建議開啟），一旦 `AuditHookPort.onOperation` 拋出異常，立即中止操作並拋出 `KmsError(AUDIT_HOOK_FAILED)`。
* **併發寫入安全**：`JsonlAuditHook` 計算 `prevHash → entryHash` 與寫檔必須在鎖保護下原子執行，確保高併發下雜湊鏈不斷裂。

### 驗收情境
* [ ] 執行 OpenBao 請求與命中 Caffeine DEK 快取的 `envelope.seal()`，兩者皆正確產出稽核事件，且後者明確標示 `cacheHit = true`。
* [ ] 檢查所有成功與失敗路徑產出的 JSONL 檔案，確認完全不包含明文、DEK、`vault:v1:` 密文或分片。
* [ ] 設定 `kms.audit.fail-closed=true` 並模擬寫入拋錯，原操作被阻斷並回傳 `AUDIT_HOOK_FAILED`。
* [ ] 多執行緒併發寫入 500 筆事件後，`AuditLogVerifier.verifyChain()` 驗證通過；手動竄改其中任意 1 字元或刪除 1 行後，驗證精準回報失敗行號。
