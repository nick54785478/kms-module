package com.kms.module.application.shared.dto.audit;

import java.util.Objects;

/**
 * 具備防竄改雜湊鏈（SHA-256 Hash Chain）之稽核紀錄純資料載體 DTO。
 *
 * <p>每筆紀錄依序串接 {@code prevHash} 與透過 Jackson 3 確定性排序序列化計算之
 * {@code entryHash = hex(SHA-256(prevHash + "|" + canonicalEventJson))}，
 * 任何單一字元竄改或刪行皆會導致後續雜湊鏈驗證失敗。
 *
 * @param sequenceNumber 嚴格遞增之 1-based 序號
 * @param event          白名單脫敏稽核事件載體（絕不含明文、密文或分片）
 * @param prevHash       前一筆紀錄之 SHA-256 雜湊（首筆創世紀錄為 64 個 {@code '0'}）
 * @param entryHash      本筆紀錄之 SHA-256 雜湊值（64 字元小寫十六進位）
 */
public record AuditChainEntryRecord(
        long sequenceNumber,
        AuditEventRecord event,
        String prevHash,
        String entryHash
) {

    /**
     * 首筆創世紀錄固定使用之前序雜湊（64 個 0）。
     */
    public static final String GENESIS_PREV_HASH = "0".repeat(64);

    /**
     * 建構期檢核必要欄位不可為空。
     */
    public AuditChainEntryRecord {
        if (sequenceNumber < 1) {
            throw new IllegalArgumentException("sequenceNumber must be >= 1");
        }
        Objects.requireNonNull(event, "event must not be null");
        Objects.requireNonNull(prevHash, "prevHash must not be null");
        Objects.requireNonNull(entryHash, "entryHash must not be null");
    }
}
