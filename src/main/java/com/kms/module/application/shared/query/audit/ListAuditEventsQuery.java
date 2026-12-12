package com.kms.module.application.shared.query.audit;

import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;

/**
 * 查詢稽核事件雜湊鏈紀錄之查詢物件（CQRS Query）。
 *
 * @param category  選填：稽核雙軌分類過濾（{@code ADMIN_ACTIVITY} 或 {@code DATA_ACCESS}）
 * @param operation 選填：操作名稱過濾（例如 {@code envelope.seal}、{@code key.rotate}）
 * @param keyRef    選填：邏輯金鑰路徑過濾
 * @param outcome   選填：執行結果過濾（{@code SUCCESS} 或 {@code FAILURE}）
 * @param cacheHit  選填：是否僅查本地快取命中（{@code true} / {@code false}）
 * @param limit     回傳筆數上限（預設 {@code 50}，合法範圍 {@code 1 ~ 500}）
 */
public record ListAuditEventsQuery(
        AuditCategory category,
        String operation,
        String keyRef,
        AuditOutcome outcome,
        Boolean cacheHit,
        int limit
) {

    /**
     * 預設單次查詢回傳筆數上限。
     */
    public static final int DEFAULT_LIMIT = 50;

    /**
     * 單次查詢最大允許回傳筆數。
     */
    public static final int MAX_LIMIT = 500;

    /**
     * 建構期驗證筆數上限合法性並正規化文字過濾條件。
     */
    public ListAuditEventsQuery {
        if (limit < 1 || limit > MAX_LIMIT) {
            throw new InvalidKmsArgumentException("limit must be between 1 and " + MAX_LIMIT);
        }
        operation = normalizeBlankToNull(operation);
        keyRef = normalizeBlankToNull(keyRef);
    }

    /**
     * 建立無過濾條件之預設查詢（最新 50 筆）。
     *
     * @return {@link ListAuditEventsQuery}
     */
    public static ListAuditEventsQuery defaultQuery() {
        return new ListAuditEventsQuery(null, null, null, null, null, DEFAULT_LIMIT);
    }

    private static String normalizeBlankToNull(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.trim();
    }
}
