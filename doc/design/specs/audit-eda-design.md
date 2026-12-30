# 安全稽核與日誌記錄 EDA（事件驅動架構）設計規格書

> **文件定位**：完整記錄 `AegisKMS (kms-module)` 模組 08 安全稽核與結構化日誌（`KMS_AUDIT`）採用 **事件驅動架構（Event-Driven Architecture, EDA）＋ 純淨六角形架構** 的設計決策、執行鏈路、安全紅線、SLF4J 輸出格式與外部宿主系統擴充指南。  
> **關聯文件**：[08-security-audit.md](../modules/08-security-audit.md) ｜ [ports-catalog.md](../architecture/ports-catalog.md) ｜ [port-to-adapter-traceability.md](../architecture/port-to-adapter-traceability.md)

---

## 1. 設計動機與架構演進

### 1.1 為什麼要改用 EDA？
原本的稽核實作採用 `CompositeAuditRecorderAdapter`（位於 `infrastructure/adapter/`），同時存在三個架構味道：
1. **Adapter 內部依賴另一個 Outbound Port**：`CompositeAuditRecorderAdapter` 實作舊版 `AuditRecorderPort`，內部又依賴 `AuditTrailRepositoryPort` 與沒有 Port 抽象的具體類 `Slf4jAuditSink`。
2. **重複的稽核樣板散落 7 處**：模組 01～07 的 7 個 `CommandService` 各自複製了相同的 `UUID` 產生、耗時計算、`try/catch` 與 `auditFailClosed` 判斷。
3. **擴充口過於陽春**：原本以裸 `List<Consumer<AuditChainEntryRecord>>` 作為外部擴充鉤子，缺乏事件語意與 `@Async`／`@TransactionalEventListener` 等框架級訂閱支援。

### 1.2 為什麼選「純 Java Port 包裝 Spring Event」而非 Spring AOP？
* **動態稽核上下文無法由 AOP 完整取得**：例如 `EnvelopeCryptoCommandService.seal()` 與 `AsymmetricCryptoCommandService.verify()` 的 `cacheHit` 屬執行中途區域變數；`decrypt` / `open` / `migrate` 失敗時的 `keyRef` 藏於解析後的密文標頭內，AOP `@Around` 在外層難以可靠捕捉。
* **維持 `application/` 100% Pure Java 與免 Spring 單元測試**：依 [.agents/AGENTS.md](../../../.agents/AGENTS.md)，應用層不得直接依賴 Spring；透過 `AuditEventPublisherPort` 包裝 `ApplicationEventPublisher`，既保有純 Java 毫秒級單元測試能力，又能在執行期享有完整 Spring Event 生態。
* **避免 AOP 代理失效導致漏記稽核**：KMS 稽核具備 `Fail-Closed` 強制合規屬性，顯式呼叫 `RecordAuditEventUseCase` 確保編譯期型別安全且絕不因 Self-Invocation 靜默漏記。

---

## 2. 六角形 EDA 架構與執行時序

### 2.1 分層依賴圖

```mermaid
flowchart LR
    subgraph App["Application Layer (100% Pure Java — 零 Spring 依賴)"]
        S01["模組 01~07 CommandServices"] --> UC["RecordAuditEventUseCase"]
        UC -.實作.-> ACS["AuditCommandService (集中 UUID / 耗時 / Fail-Closed)"]
        ACS -->|"1. 同步上鏈"| REPO["AuditTrailRepositoryPort"]
        ACS -->|"2. 上鏈後發布"| PUB["AuditEventPublisherPort"]
    end

    subgraph Infra["Infrastructure Layer (嚴格 1 對 1 Adapter 與 Event Listener)"]
        REPO -.JPA 開啟.-> JPA["JpaAuditTrailRepositoryAdapter (MySQL kms_audit_log)"]
        REPO -.JPA 關閉.-> MEM["HashChainAuditTrailRepositoryAdapter (Memory / JSONL)"]

        PUB -.實作.-> SPUB["SpringEventAuditPublisherAdapter (ApplicationEventPublisher)"]
        SPUB ==>|"publishEvent(AuditEventRecordedEvent)"| BUS(("Spring Event Bus"))

        BUS --> L1["Slf4jAuditEventListener (@EventListener) -> Slf4jAuditSink (KMS_AUDIT)"]
        BUS -.零侵入擴充.-> L2["宿主自訂 @EventListener (Kafka / SIEM / Micrometer / 資安告警)"]
    end
```

### 2.2 執行時序圖（含 Fail-Closed 保護路徑）

```mermaid
sequenceDiagram
    participant Biz as 01~07 CommandService
    participant Audit as AuditCommandService
    participant Repo as AuditTrailRepositoryPort
    participant Pub as SpringEventAuditPublisherAdapter
    participant Log as Slf4jAuditEventListener
    participant Host as 外部宿主 @EventListener

    Biz->>Audit: record(RecordAuditEventCommand)
    Note over Audit: 計算 durationMs、生成 eventId UUID、組裝白名單 AuditEventRecord

    Audit->>Repo: append(AuditEventRecord) [同步寫入 SHA-256 雜湊鏈]
    alt 上鏈寫入失敗
        Repo-->>Audit: RuntimeException (如 DB/磁碟故障)
        Note over Audit: 絕不發布 AuditEventRecordedEvent!
        alt auditFailClosed == true
            Audit-->>Biz: 拋出 AuditRecordingFailedException (AUDIT_HOOK_FAILED)
        else auditFailClosed == false
            Audit-->>Biz: 靜默返回不阻斷主流程
        end
    else 上鏈寫入成功
        Repo-->>Audit: AuditChainEntryRecord (含 sequenceNumber / prevHash / entryHash)
        Audit->>Pub: publish(new AuditEventRecordedEvent(chainEntry))
        Pub->>Log: @EventListener onAuditEventRecorded(...)
        Note over Log: 寫入 SLF4J "KMS_AUDIT" 結構化日誌
        Pub-->>Host: @EventListener (選配 @Async 推往 Kafka / SIEM / 告警)
        Audit-->>Biz: 完成返回
    end
```

---

## 3. 核心類別與職責對照表

| 分層 | 類別名稱 | 命名規範類別 | 職責說明 |
| :--- | :--- | :---: | :--- |
| **Application (Shared)** | [RecordAuditEventCommand](../../../src/main/java/com/kms/module/application/shared/command/audit/RecordAuditEventCommand.java) | `V + N + Command` | 模組 01～07 傳遞給稽核服務之白名單脫敏命令載體（含 `category`、`operation`、`keyRef`、`keyVersion`、`providerId`、`cacheHit`、`outcome`、`errorCode`、`startMs`） |
| **Application (Shared)** | [AuditEventRecordedEvent](../../../src/main/java/com/kms/module/application/shared/event/audit/AuditEventRecordedEvent.java) | `N + Ved + Event` | 上鏈完成後對外發布之不可變事件，內含已算出 `sequenceNumber` 與 `entryHash` 之 `AuditChainEntryRecord` |
| **Application (Port In)** | [RecordAuditEventUseCase](../../../src/main/java/com/kms/module/application/port/in/audit/RecordAuditEventUseCase.java) | `... + UseCase` | 應用層統一稽核寫入入口（`@FunctionalInterface`），取代 01～07 原本各自實作的稽核樣板 |
| **Application (Port Out)** | [AuditEventPublisherPort](../../../src/main/java/com/kms/module/application/port/out/audit/AuditEventPublisherPort.java) | `N + Ver + Port` | 應用層與外部事件匯流排之間的純 Java 防腐出口 |
| **Application (Service)** | [AuditCommandService](../../../src/main/java/com/kms/module/application/service/audit/AuditCommandService.java) | `... + CommandService` | 統一管理事件建構、同步上鏈、`Fail-Closed` 護欄與 EDA 事件發布 |
| **Infrastructure (Adapter)** | [SpringEventAuditPublisherAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/audit/SpringEventAuditPublisherAdapter.java) | `... + Adapter` | 實作 `AuditEventPublisherPort`，將純 Java 事件橋接至 Spring `ApplicationEventPublisher` |
| **Infrastructure (Audit)** | [Slf4jAuditEventListener](../../../src/main/java/com/kms/module/infrastructure/audit/Slf4jAuditEventListener.java) | Event Subscriber | 以 `@EventListener` 訂閱 `AuditEventRecordedEvent` 並轉交 `Slf4jAuditSink` 寫出日誌 |
| **Infrastructure (Audit)** | [Slf4jAuditSink](../../../src/main/java/com/kms/module/infrastructure/audit/Slf4jAuditSink.java) | Logging Sink | 專責將白名單欄位格式化輸出至獨立 `KMS_AUDIT` SLF4J Logger |
| **Configuration** | [KmsAutoConfiguration](../../../src/main/java/com/kms/module/config/KmsAutoConfiguration.java) | Composition Root | 自動註冊 `SpringEventAuditPublisherAdapter`、`Slf4jAuditEventListener` 與 `AuditCommandService` |

---

## 4. 兩大安全紅線（不可違反之不變量）

### 紅線 1：雜湊鏈持久化必須「同步執行」，上鏈失敗絕不發布事件
* `AuditTrailRepositoryPort.append(event)` 必須在呼叫執行緒內**同步完成**：
  1. 確保 `kms.audit.fail-closed=true` 時，寫入失敗能即時拋出 `AuditRecordingFailedException`（`AUDIT_HOOK_FAILED`）阻斷高風險操作；若改為 `@Async`，主業務早已回傳 `200 OK`，`Fail-Closed` 形同虛設。
  2. 確保 SHA-256 雜湊鏈序號（`1 → 2 → 3`）嚴格單調連續且不因進程異常遺失緩衝事件。
  3. 唯有 `append()` 確實落盤並回傳 `AuditChainEntryRecord` 後，才會執行 `auditEventPublisherPort.publish(...)`，杜絕「資料庫沒寫進去、下游 SIEM 卻收到假事件」的雙寫不一致。

### 紅線 2：下游慢速／外部監聽器必須自行隔離延遲與例外
* Spring `ApplicationEventPublisher.publishEvent(...)` 預設為**同步派發**：
  * 內建 [Slf4jAuditEventListener](../../../src/main/java/com/kms/module/infrastructure/audit/Slf4jAuditEventListener.java) 僅輸出本機 SLF4J 日誌，延遲為微秒級，適合同步執行。
  * 外部系統若訂閱事件去呼叫 **Kafka、Webhook、Slack 或外部 SIEM**，**必須**於監聽方法加上 `@Async`（或 `@TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)`）並於監聽器內妥善捕獲例外，避免外部通知服務抖動拖慢或中斷核心加解密 API。

---

## 5. SLF4J 結構化稽核日誌規格（`KMS_AUDIT`）

[Slf4jAuditSink](../../../src/main/java/com/kms/module/infrastructure/audit/Slf4jAuditSink.java) 使用獨立 Logger 名稱 **`KMS_AUDIT`**，僅輸出白名單脫敏中繼資料（**絕不包含明文、密文、DEK、分片或私鑰**）：

```text
19:44:00.719 [main] INFO KMS_AUDIT -- eventId=abb920dc-d808-4b0a-9c0c-dffec16a9d7c category=ADMIN_ACTIVITY operation=key.create provider=in-memory keyRef=keys/audit-payment-kek keyVersion=1 cacheHit=false outcome=SUCCESS errorCode=null durationMs=0 timestampMs=1798631040716
19:44:00.737 [main] INFO KMS_AUDIT -- eventId=167882f1-c665-42fe-b9af-7f95cec304bd category=DATA_ACCESS operation=envelope.seal provider=in-memory keyRef=keys/audit-payment-kek keyVersion=1 cacheHit=true outcome=SUCCESS errorCode=null durationMs=0 timestampMs=1798631040737
```

### Logback 獨立分流範例（供正式環境收集至 ELK / Loki）
```xml
<appender name="KMS_AUDIT_FILE" class="ch.qos.logback.core.rolling.RollingFileAppender">
    <file>./logs/kms-audit.log</file>
    <rollingPolicy class="ch.qos.logback.core.rolling.TimeBasedRollingPolicy">
        <fileNamePattern>./logs/kms-audit.%d{yyyy-MM-dd}.log.gz</fileNamePattern>
        <maxHistory>90</maxHistory>
    </rollingPolicy>
    <encoder>
        <pattern>%d{yyyy-MM-dd'T'HH:mm:ss.SSSXXX} %-5level %logger{15} -- %msg%n</pattern>
    </encoder>
</appender>

<logger name="KMS_AUDIT" level="INFO" additivity="false">
    <appender-ref ref="KMS_AUDIT_FILE"/>
</logger>
```

---

## 6. 宿主系統零侵入訂閱擴充範例

外部 Spring Boot 專案引入 `kms-module` 後，無需修改任何模組程式碼，只需新增 Bean 監聽 `AuditEventRecordedEvent` 即可擴充：

### 範例 A：非同步轉發至 Kafka / SIEM（不拖慢加解密延遲）
```java
@Component
public class SiemAuditEventForwarder {

    @Async
    @EventListener
    public void forwardToSiem(AuditEventRecordedEvent event) {
        AuditChainEntryRecord entry = event.chainEntry();
        // 具備完整 sequenceNumber、prevHash、entryHash 與脫敏 event 欄位
        // 送往 Kafka / Splunk / Elastic SIEM（內部自行 try-catch 記錄告警）
    }
}
```

### 範例 B：即時資安異常告警（偵測保險箱封存或竄改攻擊）
```java
@Component
public class SecurityAlertAuditListener {

    @Async
    @EventListener
    public void onSecurityIncident(AuditEventRecordedEvent event) {
        AuditEventRecord record = event.chainEntry().event();
        if (record.outcome() == AuditOutcome.FAILURE
                && (record.errorCode() == KmsErrorCode.INTEGRITY_CHECK_FAILED
                    || record.errorCode() == KmsErrorCode.INVALID_UNSEAL_CREDENTIAL)) {
            // 觸發 Slack / PagerDuty 資安告警
        }
    }
}
```

---

## 7. 測試驗證對應

所有 EDA 行為與安全不變量皆已納入自動化測試 [SecurityAuditUseCaseTest.java](../../../src/test/java/com/kms/module/application/service/audit/SecurityAuditUseCaseTest.java)：
* `shouldCaptureCacheHitAuditTrailPublishSpringEventsVerifyHashChainAndNeverLeakSecrets`：驗證真實 Spring Context 下 `AuditCommandService` ➔ `SpringEventAuditPublisherAdapter` ➔ `Slf4jAuditEventListener` 與宿主自訂 `@EventListener` 依序收到序號 `1, 2, 3` 之 `AuditEventRecordedEvent`，並確認本地快取命中標註 `cacheHit = true` 且零機密洩漏。
* `shouldAbortOperationAndNotPublishEventWhenAuditFailsInFailClosedMode`：驗證 `auditFailClosed = true` 且底層 `AuditTrailRepositoryPort.append` 失敗時，必拋出 `AuditRecordingFailedException`（`AUDIT_HOOK_FAILED`）且 `AuditEventPublisherPort` 發布次數嚴格為 `0`。
