package com.kms.module.application.port.in.audit;

import com.kms.module.application.shared.query.audit.VerifyAuditChainQuery;
import com.kms.module.application.shared.view.audit.AuditChainVerifiedView;

/**
 * 驗證稽核雜湊鏈防竄改完整性之業務合約（Application Inbound Port / Use Case）。
 */
public interface VerifyAuditChainUseCase {

    /**
     * 逐筆重算 SHA-256 驗證稽核雜湊鏈是否完整無竄改、無刪行或無斷鏈。
     *
     * @param query 驗證查詢物件
     * @return {@link AuditChainVerifiedView}
     */
    AuditChainVerifiedView verifyChain(VerifyAuditChainQuery query);
}
