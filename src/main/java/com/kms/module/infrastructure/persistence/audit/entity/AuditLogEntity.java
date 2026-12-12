package com.kms.module.infrastructure.persistence.audit.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

/**
 * 選配 JPA 稽核雜湊鏈持久化實體（{@code kms_audit_log}，嚴格僅存放白名單脫敏欄位與雜湊鏈）。
 *
 * <p>遵循 {@code N + Entity} 命名規範，絕不包含任何明文、密文、私鑰或解封分片。
 */
@Entity
@Table(
        name = "kms_audit_log",
        indexes = {
                @Index(name = "idx_kms_audit_seq", columnList = "sequence_number"),
                @Index(name = "idx_kms_audit_key_ref", columnList = "key_ref"),
                @Index(name = "idx_kms_audit_operation", columnList = "operation")
        }
)
public class AuditLogEntity {

    @Id
    @Column(name = "event_id", length = 64, nullable = false, updatable = false)
    private String eventId;

    @Column(name = "sequence_number", nullable = false, updatable = false)
    private long sequenceNumber;

    @Column(name = "category", length = 32, nullable = false, updatable = false)
    private String category;

    @Column(name = "operation", length = 128, nullable = false, updatable = false)
    private String operation;

    @Column(name = "key_ref", length = 512, updatable = false)
    private String keyRef;

    @Column(name = "key_version", updatable = false)
    private Integer keyVersion;

    @Column(name = "provider_id", length = 64, updatable = false)
    private String providerId;

    @Column(name = "cache_hit", nullable = false, updatable = false)
    private boolean cacheHit;

    @Column(name = "outcome", length = 16, nullable = false, updatable = false)
    private String outcome;

    @Column(name = "error_code", length = 64, updatable = false)
    private String errorCode;

    @Column(name = "duration_ms", nullable = false, updatable = false)
    private long durationMs;

    @Column(name = "timestamp_ms", nullable = false, updatable = false)
    private long timestampMs;

    @Column(name = "prev_hash", length = 64, nullable = false, updatable = false)
    private String prevHash;

    @Column(name = "entry_hash", length = 64, nullable = false, updatable = false)
    private String entryHash;

    /**
     * JPA 規範所需無參數建構子。
     */
    protected AuditLogEntity() {
    }

    /**
     * 建立不可變稽核雜湊鏈持久化實體。
     *
     * @param eventId        事件 UUID
     * @param sequenceNumber 雜湊鏈序號
     * @param category       雙軌分類
     * @param operation      操作名稱
     * @param keyRef         邏輯金鑰路徑
     * @param keyVersion     版本號
     * @param providerId     引擎識別
     * @param cacheHit       是否命中本地快取
     * @param outcome        結果
     * @param errorCode      錯誤碼
     * @param durationMs     耗時毫秒
     * @param timestampMs    事件時間戳
     * @param prevHash       前序雜湊
     * @param entryHash      本筆雜湊
     */
    public AuditLogEntity(
            String eventId,
            long sequenceNumber,
            String category,
            String operation,
            String keyRef,
            Integer keyVersion,
            String providerId,
            boolean cacheHit,
            String outcome,
            String errorCode,
            long durationMs,
            long timestampMs,
            String prevHash,
            String entryHash
    ) {
        this.eventId = eventId;
        this.sequenceNumber = sequenceNumber;
        this.category = category;
        this.operation = operation;
        this.keyRef = keyRef;
        this.keyVersion = keyVersion;
        this.providerId = providerId;
        this.cacheHit = cacheHit;
        this.outcome = outcome;
        this.errorCode = errorCode;
        this.durationMs = durationMs;
        this.timestampMs = timestampMs;
        this.prevHash = prevHash;
        this.entryHash = entryHash;
    }

    /** @return 事件 UUID */
    public String getEventId() {
        return eventId;
    }

    /** @return 雜湊鏈序號 */
    public long getSequenceNumber() {
        return sequenceNumber;
    }

    /** @return 雙軌分類 */
    public String getCategory() {
        return category;
    }

    /** @return 操作名稱 */
    public String getOperation() {
        return operation;
    }

    /** @return 邏輯金鑰路徑 */
    public String getKeyRef() {
        return keyRef;
    }

    /** @return 金鑰版本號 */
    public Integer getKeyVersion() {
        return keyVersion;
    }

    /** @return 引擎識別 */
    public String getProviderId() {
        return providerId;
    }

    /** @return 是否命中本地快取 */
    public boolean isCacheHit() {
        return cacheHit;
    }

    /** @return 執行結果 */
    public String getOutcome() {
        return outcome;
    }

    /** @return 錯誤碼 */
    public String getErrorCode() {
        return errorCode;
    }

    /** @return 耗時毫秒 */
    public long getDurationMs() {
        return durationMs;
    }

    /** @return 事件時間戳 */
    public long getTimestampMs() {
        return timestampMs;
    }

    /** @return 前序雜湊 */
    public String getPrevHash() {
        return prevHash;
    }

    /** @return 本筆雜湊 */
    public String getEntryHash() {
        return entryHash;
    }
}
