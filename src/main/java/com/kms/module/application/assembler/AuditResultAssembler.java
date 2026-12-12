package com.kms.module.application.assembler;

import com.kms.module.application.shared.dto.audit.AuditChainEntryRecord;
import com.kms.module.application.shared.dto.audit.AuditMetricsSnapshot;
import com.kms.module.application.shared.view.audit.AuditMetricsGottenView;
import com.kms.module.application.shared.view.audit.AuditTrailSearchedView;
import java.util.List;
import java.util.Objects;

/**
 * 稽核追蹤與觀測指標應用層結果組裝器（Assembler）。
 */
public class AuditResultAssembler {

    /**
     * 組裝稽核雜湊鏈紀錄查詢投影視圖。
     *
     * @param entries         符合過濾條件之稽核紀錄清單
     * @param latestSequence  系統目前最新序號
     * @param latestEntryHash 系統目前頂端雜湊
     * @return {@link AuditTrailSearchedView}
     */
    public AuditTrailSearchedView toSearchedView(
            List<AuditChainEntryRecord> entries,
            long latestSequence,
            String latestEntryHash
    ) {
        List<AuditChainEntryRecord> copy = List.copyOf(Objects.requireNonNull(entries, "entries must not be null"));
        return new AuditTrailSearchedView(copy, copy.size(), latestSequence, latestEntryHash);
    }

    /**
     * 組裝營運觀測指標投影視圖。
     *
     * @param snapshot 指標快照 DTO
     * @return {@link AuditMetricsGottenView}
     */
    public AuditMetricsGottenView toMetricsView(AuditMetricsSnapshot snapshot) {
        Objects.requireNonNull(snapshot, "snapshot must not be null");
        return new AuditMetricsGottenView(
                snapshot.totalOperations(),
                snapshot.successCount(),
                snapshot.failureCount(),
                snapshot.cacheHitCount(),
                snapshot.cacheMissCount(),
                snapshot.cacheHitRatio(),
                snapshot.operationCounts(),
                snapshot.errorCodeCounts()
        );
    }
}
