package com.kms.module.infrastructure.audit;

import com.kms.module.application.shared.dto.audit.AuditChainEntryRecord;
import com.kms.module.application.shared.view.audit.AuditChainVerifiedView;
import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;

/**
 * 離線與線上防竄改稽核雜湊鏈驗證工具（支援 JSONL 稽核檔與記憶體紀錄集合）。
 *
 * <p>逐行檢查創世雜湊（64 個 0）、單調遞增序號、{@code prevHash} 連續性與
 * 重新計算之 SHA-256 {@code entryHash}，若發現任一字元遭竄改、刪行或重排，立即精準回報第一個異常序號。
 */
public final class JsonlAuditLogVerifier {

    private JsonlAuditLogVerifier() {
    }

    /**
     * 離線驗證 JSONL 稽核檔之完整雜湊鏈。
     *
     * @param jsonlPath JSONL 稽核檔案路徑
     * @return {@link AuditChainVerifiedView} 驗證結果
     */
    public static AuditChainVerifiedView verifyFile(Path jsonlPath) {
        Objects.requireNonNull(jsonlPath, "jsonlPath must not be null");
        if (!Files.exists(jsonlPath)) {
            return new AuditChainVerifiedView(
                    true,
                    0L,
                    null,
                    null,
                    AuditChainEntryRecord.GENESIS_PREV_HASH
            );
        }
        String expectedPrevHash = AuditChainEntryRecord.GENESIS_PREV_HASH;
        long expectedSequence = 1L;
        long verifiedCount = 0L;

        try (BufferedReader reader = Files.newBufferedReader(jsonlPath, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isBlank()) {
                    continue;
                }
                AuditChainEntryRecord entry;
                try {
                    entry = CanonicalAuditJsonSerializer.fromJsonLine(line);
                } catch (RuntimeException ex) {
                    return new AuditChainVerifiedView(
                            false,
                            verifiedCount,
                            expectedSequence,
                            "Malformed JSONL audit record at line/sequence " + expectedSequence,
                            expectedPrevHash
                    );
                }
                AuditChainVerifiedView mismatch = validateEntry(entry, expectedSequence, expectedPrevHash, verifiedCount);
                if (mismatch != null) {
                    return mismatch;
                }
                expectedPrevHash = entry.entryHash();
                expectedSequence++;
                verifiedCount++;
            }
            return new AuditChainVerifiedView(true, verifiedCount, null, null, expectedPrevHash);
        } catch (IOException ex) {
            return new AuditChainVerifiedView(
                    false,
                    verifiedCount,
                    expectedSequence,
                    "Failed to read JSONL audit file: " + ex.getMessage(),
                    expectedPrevHash
            );
        }
    }

    /**
     * 驗證記憶體中依序排列之稽核雜湊鏈清單。
     *
     * @param entries 依序號遞增排列之雜湊鏈條目清單
     * @return {@link AuditChainVerifiedView} 驗證結果
     */
    public static AuditChainVerifiedView verifyEntries(List<AuditChainEntryRecord> entries) {
        Objects.requireNonNull(entries, "entries must not be null");
        if (entries.isEmpty()) {
            return new AuditChainVerifiedView(
                    true,
                    0L,
                    null,
                    null,
                    AuditChainEntryRecord.GENESIS_PREV_HASH
            );
        }
        String expectedPrevHash = entries.get(0).sequenceNumber() == 1L
                ? AuditChainEntryRecord.GENESIS_PREV_HASH
                : entries.get(0).prevHash();
        long expectedSequence = entries.get(0).sequenceNumber();
        long verifiedCount = 0L;

        for (AuditChainEntryRecord entry : entries) {
            AuditChainVerifiedView mismatch = validateEntry(entry, expectedSequence, expectedPrevHash, verifiedCount);
            if (mismatch != null) {
                return mismatch;
            }
            expectedPrevHash = entry.entryHash();
            expectedSequence++;
            verifiedCount++;
        }
        return new AuditChainVerifiedView(true, verifiedCount, null, null, expectedPrevHash);
    }

    private static AuditChainVerifiedView validateEntry(
            AuditChainEntryRecord entry,
            long expectedSequence,
            String expectedPrevHash,
            long verifiedCount
    ) {
        if (entry.sequenceNumber() != expectedSequence) {
            return new AuditChainVerifiedView(
                    false,
                    verifiedCount,
                    expectedSequence,
                    "Sequence discontinuity detected: expected " + expectedSequence + " but found " + entry.sequenceNumber(),
                    expectedPrevHash
            );
        }
        if (!expectedPrevHash.equals(entry.prevHash())) {
            return new AuditChainVerifiedView(
                    false,
                    verifiedCount,
                    entry.sequenceNumber(),
                    "prevHash mismatch detected at sequence " + entry.sequenceNumber() + " (possible line deletion or reorder)",
                    expectedPrevHash
            );
        }
        String recomputed = CanonicalAuditJsonSerializer.computeEntryHash(entry.prevHash(), entry.event());
        if (!recomputed.equals(entry.entryHash())) {
            return new AuditChainVerifiedView(
                    false,
                    verifiedCount,
                    entry.sequenceNumber(),
                    "entryHash mismatch detected at sequence " + entry.sequenceNumber() + " (record content tampered)",
                    expectedPrevHash
            );
        }
        return null;
    }
}
