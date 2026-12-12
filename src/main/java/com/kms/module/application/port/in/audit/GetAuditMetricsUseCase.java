package com.kms.module.application.port.in.audit;

import com.kms.module.application.shared.query.audit.GetAuditMetricsQuery;
import com.kms.module.application.shared.view.audit.AuditMetricsGottenView;

/**
 * 查詢 KMS 稽核與本地快取營運觀測指標之業務合約（Application Inbound Port / Use Case）。
 */
public interface GetAuditMetricsUseCase {

    /**
     * 取得目前總操作數、成功／失敗次數、本地快取命中率與各操作／錯誤碼分佈統計。
     *
     * @param query 指標查詢物件
     * @return {@link AuditMetricsGottenView}
     */
    AuditMetricsGottenView getMetrics(GetAuditMetricsQuery query);
}
