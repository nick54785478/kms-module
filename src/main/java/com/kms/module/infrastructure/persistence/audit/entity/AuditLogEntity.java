package com.kms.module.infrastructure.persistence.audit.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

/**
 * 安全稽核防竄改雜湊鏈持久化實體（Persistence Entity，對應資料表 {@code kms_audit_log}）。
 *
 * <p>遵循 {@code N + Entity} 命名規範，為嚴格只新增（Append-Only）、不可修改（所有欄位皆設
 * {@code updatable = false}）之稽核紀錄表：
 * <ul>
 *   <li>僅存放白名單脫敏中繼資料與 SHA-256 雜湊鏈（{@code prev_hash} / {@code entry_hash}）。</li>
 *   <li><strong>絕不包含</strong>任何明文、密文、對稱／非對稱金鑰材料、DEK 或解封分片。</li>
 *   <li>於 {@code sequence_number}、{@code key_ref} 與 {@code operation} 建立索引，支援高效驗鏈與條件查詢。</li>
 * </ul>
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

    /**
     * 主鍵：單筆稽核事件之全域唯一識別碼（UUID 字串，對應欄位 {@code event_id}，最大長度 64，不可為空且不可修改）。
     */
    @Id
    @Column(name = "event_id", length = 64, nullable = false, updatable = false)
    private String eventId;

    /**
     * 雜湊鏈嚴格單調遞增序號（自 {@code 1} 起跳，對應欄位 {@code sequence_number}，供連續性與防刪行驗證使用）。
     */
    @Column(name = "sequence_number", nullable = false, updatable = false)
    private long sequenceNumber;

    /**
     * 雙軌稽核事件分類（對應欄位 {@code category}，合法值：{@code ADMIN_ACTIVITY} 或 {@code DATA_ACCESS}）。
     */
    @Column(name = "category", length = 32, nullable = false, updatable = false)
    private String category;

    /**
     * KMS 操作代號（對應欄位 {@code operation}，例如 {@code barrier.unseal}、{@code key.rotate}、{@code envelope.seal}）。
     */
    @Column(name = "operation", length = 128, nullable = false, updatable = false)
    private String operation;

    /**
     * 關聯之正規化邏輯金鑰路徑（對應欄位 {@code key_ref}，例如 {@code keys/orders-payment-kek}；非金鑰操作如保險箱或亂數為 {@code null}）。
     */
    @Column(name = "key_ref", length = 512, updatable = false)
    private String keyRef;

    /**
     * 實際參與運算之金鑰版本號（對應欄位 {@code key_version}；失敗、清除或無版本概念之操作為 {@code null}）。
     */
    @Column(name = "key_version", updatable = false)
    private Integer keyVersion;

    /**
     * 執行本次操作之底層密碼學引擎識別代號（對應欄位 {@code provider_id}，例如 {@code openbao}、{@code in-memory}）。
     */
    @Column(name = "provider_id", length = 64, updatable = false)
    private String providerId;

    /**
     * 是否命中本地安全快取（對應欄位 {@code cache_hit}；{@code true} 表示由本地 Caffeine DEK／公鑰快取完成，未發送遠端請求至 OpenBao）。
     */
    @Column(name = "cache_hit", nullable = false, updatable = false)
    private boolean cacheHit;

    /**
     * 操作執行結果狀態（對應欄位 {@code outcome}，合法值：{@code SUCCESS} 或 {@code FAILURE}）。
     */
    @Column(name = "outcome", length = 16, nullable = false, updatable = false)
    private String outcome;

    /**
     * 操作失敗時對應之 KMS 標準錯誤碼（對應欄位 {@code error_code}，例如 {@code BARRIER_SEALED}、{@code INTEGRITY_CHECK_FAILED}；成功時為 {@code null}）。
     */
    @Column(name = "error_code", length = 64, updatable = false)
    private String errorCode;

    /**
     * 該次操作之端對端執行耗時（單位：毫秒，對應欄位 {@code duration_ms}，恆為非負整數）。
     */
    @Column(name = "duration_ms", nullable = false, updatable = false)
    private long durationMs;

    /**
     * 事件發生時間戳（UTC Epoch 毫秒，對應欄位 {@code timestamp_ms}）。
     */
    @Column(name = "timestamp_ms", nullable = false, updatable = false)
    private long timestampMs;

    /**
     * 前一筆稽核紀錄之 64 字元小寫十六進位 SHA-256 雜湊值（對應欄位 {@code prev_hash}；第 1 筆創世紀錄固定為 64 個 {@code 0}）。
     */
    @Column(name = "prev_hash", length = 64, nullable = false, updatable = false)
    private String prevHash;

    /**
     * 本筆稽核紀錄之 64 字元小寫十六進位 SHA-256 雜湊值（對應欄位 {@code entry_hash}，由 {@code prevHash + Canonical JSON} 計算產出，用於防竄改驗證）。
     */
    @Column(name = "entry_hash", length = 64, nullable = false, updatable = false)
    private String entryHash;

    /**
     * JPA / Hibernate 規範所需之受保護無參數建構子（僅供 ORM 反射實例化使用）。
     */
    protected AuditLogEntity() {
    }

    /**
     * 建立不可變（Append-Only）之稽核雜湊鏈持久化實體。
     *
     * @param eventId        事件全域唯一識別碼（UUID 字串）
     * @param sequenceNumber 雜湊鏈單調遞增序號（自 {@code 1} 起跳）
     * @param category       雙軌稽核分類（{@code ADMIN_ACTIVITY} 或 {@code DATA_ACCESS}）
     * @param operation      KMS 操作代號（例如 {@code key.create}、{@code envelope.seal}）
     * @param keyRef         正規化邏輯金鑰路徑（非金鑰操作可為 {@code null}）
     * @param keyVersion     實際使用之金鑰版本號（失敗或無版本操作可為 {@code null}）
     * @param providerId     底層加密引擎識別代號（例如 {@code openbao}、{@code in-memory}）
     * @param cacheHit       是否命中本地 DEK 或公鑰快取
     * @param outcome        執行結果（{@code SUCCESS} 或 {@code FAILURE}）
     * @param errorCode      失敗時之 KMS 錯誤碼（成功時為 {@code null}）
     * @param durationMs     操作執行耗時（毫秒）
     * @param timestampMs    事件發生時間戳（UTC Epoch 毫秒）
     * @param prevHash       前一筆紀錄之 64 字元 SHA-256 雜湊（創世紀錄為 64 個 {@code 0}）
     * @param entryHash      本筆紀錄之 64 字元 SHA-256 雜湊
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

    /**
     * 取得單筆稽核事件之全域唯一識別碼（UUID）。
     *
     * @return 事件 UUID 字串
     */
    public String getEventId() {
        return eventId;
    }

    /**
     * 取得雜湊鏈單調遞增序號。
     *
     * @return 雜湊鏈序號（自 {@code 1} 起跳）
     */
    public long getSequenceNumber() {
        return sequenceNumber;
    }

    /**
     * 取得雙軌稽核事件分類名稱。
     *
     * @return 分類名稱（{@code ADMIN_ACTIVITY} 或 {@code DATA_ACCESS}）
     */
    public String getCategory() {
        return category;
    }

    /**
     * 取得 KMS 操作代號。
     *
     * @return 操作代號字串（如 {@code envelope.seal}）
     */
    public String getOperation() {
        return operation;
    }

    /**
     * 取得關聯之正規化邏輯金鑰路徑。
     *
     * @return 邏輯金鑰路徑（非金鑰操作回傳 {@code null}）
     */
    public String getKeyRef() {
        return keyRef;
    }

    /**
     * 取得實際參與運算之金鑰版本號。
     *
     * @return 金鑰版本號（失敗或無版本操作回傳 {@code null}）
     */
    public Integer getKeyVersion() {
        return keyVersion;
    }

    /**
     * 取得執行操作之底層密碼學引擎識別代號。
     *
     * @return 引擎識別代號（如 {@code openbao}、{@code in-memory}）
     */
    public String getProviderId() {
        return providerId;
    }

    /**
     * 取得本次操作是否命中本地安全快取。
     *
     * @return 若命中本地 DEK 或公鑰快取回傳 {@code true}，否則回傳 {@code false}
     */
    public boolean isCacheHit() {
        return cacheHit;
    }

    /**
     * 取得操作執行結果狀態。
     *
     * @return 結果狀態（{@code SUCCESS} 或 {@code FAILURE}）
     */
    public String getOutcome() {
        return outcome;
    }

    /**
     * 取得操作失敗時之 KMS 錯誤碼。
     *
     * @return KMS 錯誤碼字串（成功時回傳 {@code null}）
     */
    public String getErrorCode() {
        return errorCode;
    }

    /**
     * 取得操作執行耗時。
     *
     * @return 執行耗時（毫秒）
     */
    public long getDurationMs() {
        return durationMs;
    }

    /**
     * 取得事件發生時間戳（UTC Epoch 毫秒）。
     *
     * @return 事件時間戳毫秒值
     */
    public long getTimestampMs() {
        return timestampMs;
    }

    /**
     * 取得前一筆稽核紀錄之 SHA-256 雜湊值。
     *
     * @return 64 字元小寫十六進位前序雜湊（創世紀錄為 64 個 {@code 0}）
     */
    public String getPrevHash() {
        return prevHash;
    }

    /**
     * 取得本筆稽核紀錄之 SHA-256 雜湊值。
     *
     * @return 64 字元小寫十六進位本筆雜湊
     */
    public String getEntryHash() {
        return entryHash;
    }
}
