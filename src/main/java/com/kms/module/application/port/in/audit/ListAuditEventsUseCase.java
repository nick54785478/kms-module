package com.kms.module.application.port.in.audit;

import com.kms.module.application.shared.query.audit.ListAuditEventsQuery;
import com.kms.module.application.shared.view.audit.AuditTrailSearchedView;

/**
 * 查詢脫敏稽核事件雜湊鏈紀錄之業務合約（Application Inbound Port / Use Case）。
 */
public interface ListAuditEventsUseCase {

    /**
     * 依指定過濾條件查詢近期稽核雜湊鏈紀錄（涵蓋遠端 OpenBao 呼叫與本地快取命中 {@code cacheHit=true}）。
     *
     * @param query 查詢條件
     * @return {@link AuditTrailSearchedView}
     */
    AuditTrailSearchedView listEvents(ListAuditEventsQuery query);
}
