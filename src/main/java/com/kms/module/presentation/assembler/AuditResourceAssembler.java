package com.kms.module.presentation.assembler;

import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditChainEntryRecord;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.query.audit.ListAuditEventsQuery;
import com.kms.module.application.shared.view.audit.AuditChainVerifiedView;
import com.kms.module.application.shared.view.audit.AuditMetricsGottenView;
import com.kms.module.application.shared.view.audit.AuditTrailSearchedView;
import com.kms.module.presentation.resource.out.audit.AuditChainEntryResource;
import com.kms.module.presentation.resource.out.audit.AuditChainVerifiedResource;
import com.kms.module.presentation.resource.out.audit.AuditMetricsRetrievedResource;
import com.kms.module.presentation.resource.out.audit.AuditTrailListedResource;
import java.util.List;
import java.util.Locale;

/**
 * 安全稽核與雜湊鏈表現層防腐轉換器（ACL Assembler）。
 */
public class AuditResourceAssembler {

    /**
     * 轉換稽核查詢參數為 {@link ListAuditEventsQuery}。
     *
     * @param rawCategory 選填分類字串
     * @param operation   選填操作名稱
     * @param keyRef      選填金鑰路徑
     * @param rawOutcome  選填結果字串
     * @param cacheHit    選填快取命中標記
     * @param limit       選填筆數上限
     * @return {@link ListAuditEventsQuery}
     */
    public ListAuditEventsQuery toListQuery(
            String rawCategory,
            String operation,
            String keyRef,
            String rawOutcome,
            Boolean cacheHit,
            Integer limit
    ) {
        AuditCategory category = parseEnumNullable(AuditCategory.class, rawCategory, "category");
        AuditOutcome outcome = parseEnumNullable(AuditOutcome.class, rawOutcome, "outcome");
        int resolvedLimit = (limit == null) ? ListAuditEventsQuery.DEFAULT_LIMIT : limit;
        return new ListAuditEventsQuery(category, operation, keyRef, outcome, cacheHit, resolvedLimit);
    }

    /**
     * 轉換稽核雜湊鏈查詢視圖為回應資源。
     *
     * @param view 稽核雜湊鏈查詢視圖
     * @return {@link AuditTrailListedResource}
     */
    public AuditTrailListedResource toListedResource(AuditTrailSearchedView view) {
        List<AuditChainEntryResource> items = view.entries().stream()
                .map(this::toEntryResource)
                .toList();
        return new AuditTrailListedResource(
                items,
                view.totalReturned(),
                view.latestSequence(),
                view.latestEntryHash()
        );
    }

    /**
     * 轉換雜湊鏈驗證視圖為回應資源。
     *
     * @param view 雜湊鏈驗證視圖
     * @return {@link AuditChainVerifiedResource}
     */
    public AuditChainVerifiedResource toVerifiedResource(AuditChainVerifiedView view) {
        return new AuditChainVerifiedResource(
                view.valid(),
                view.verifiedCount(),
                view.firstBrokenSequence(),
                view.failureReason(),
                view.headHash()
        );
    }

    /**
     * 轉換營運觀測指標視圖為回應資源。
     *
     * @param view 觀測指標視圖
     * @return {@link AuditMetricsRetrievedResource}
     */
    public AuditMetricsRetrievedResource toMetricsResource(AuditMetricsGottenView view) {
        return new AuditMetricsRetrievedResource(
                view.totalOperations(),
                view.successCount(),
                view.failureCount(),
                view.cacheHitCount(),
                view.cacheMissCount(),
                view.cacheHitRatio(),
                view.operationCounts(),
                view.errorCodeCounts()
        );
    }

    private AuditChainEntryResource toEntryResource(AuditChainEntryRecord entry) {
        AuditEventRecord ev = entry.event();
        return new AuditChainEntryResource(
                entry.sequenceNumber(),
                ev.eventId(),
                ev.category().name(),
                ev.operation(),
                ev.keyRef(),
                ev.keyVersion(),
                ev.providerId(),
                ev.cacheHit(),
                ev.outcome().name(),
                ev.errorCode() != null ? ev.errorCode().name() : null,
                ev.durationMs(),
                ev.timestampMs(),
                entry.prevHash(),
                entry.entryHash()
        );
    }

    private <E extends Enum<E>> E parseEnumNullable(Class<E> enumType, String raw, String fieldName) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return Enum.valueOf(enumType, raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException ex) {
            throw new InvalidKmsArgumentException("Unsupported " + fieldName + ": " + raw);
        }
    }
}
