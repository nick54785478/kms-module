package com.kms.module.application.service.audit;

import com.kms.module.application.assembler.AuditResultAssembler;
import com.kms.module.application.port.in.audit.GetAuditMetricsUseCase;
import com.kms.module.application.port.in.audit.ListAuditEventsUseCase;
import com.kms.module.application.port.in.audit.VerifyAuditChainUseCase;
import com.kms.module.application.port.out.audit.AuditTrailRepositoryPort;
import com.kms.module.application.shared.dto.audit.AuditChainEntryRecord;
import com.kms.module.application.shared.query.audit.GetAuditMetricsQuery;
import com.kms.module.application.shared.query.audit.ListAuditEventsQuery;
import com.kms.module.application.shared.query.audit.VerifyAuditChainQuery;
import com.kms.module.application.shared.view.audit.AuditChainVerifiedView;
import com.kms.module.application.shared.view.audit.AuditMetricsGottenView;
import com.kms.module.application.shared.view.audit.AuditTrailSearchedView;
import java.util.List;
import java.util.Objects;

/**
 * 安全稽核查詢、雜湊鏈驗證與觀測指標應用服務（CQRS Query Service）。
 *
 * <p>實作模組 08 全部 3 個查詢／驗證 UseCase：
 * {@link ListAuditEventsUseCase}、{@link VerifyAuditChainUseCase} 與 {@link GetAuditMetricsUseCase}。
 */
public class AuditQueryService implements
        ListAuditEventsUseCase,
        VerifyAuditChainUseCase,
        GetAuditMetricsUseCase {

    private final AuditTrailRepositoryPort auditTrailRepositoryPort;
    private final AuditResultAssembler assembler;

    /**
     * 建立安全稽核查詢應用服務。
     *
     * @param auditTrailRepositoryPort 防竄改雜湊鏈稽核儲存庫 Port
     * @param assembler                稽核結果組裝器
     */
    public AuditQueryService(
            AuditTrailRepositoryPort auditTrailRepositoryPort,
            AuditResultAssembler assembler
    ) {
        this.auditTrailRepositoryPort = Objects.requireNonNull(
                auditTrailRepositoryPort,
                "auditTrailRepositoryPort must not be null"
        );
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public AuditTrailSearchedView listEvents(ListAuditEventsQuery query) {
        ListAuditEventsQuery effective = (query == null) ? ListAuditEventsQuery.defaultQuery() : query;
        List<AuditChainEntryRecord> entries = auditTrailRepositoryPort.search(
                effective.category(),
                effective.operation(),
                effective.keyRef(),
                effective.outcome(),
                effective.cacheHit(),
                effective.limit()
        );
        return assembler.toSearchedView(
                entries,
                auditTrailRepositoryPort.latestSequence(),
                auditTrailRepositoryPort.latestEntryHash()
        );
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public AuditChainVerifiedView verifyChain(VerifyAuditChainQuery query) {
        return auditTrailRepositoryPort.verifyChain();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public AuditMetricsGottenView getMetrics(GetAuditMetricsQuery query) {
        return assembler.toMetricsView(auditTrailRepositoryPort.getMetricsSnapshot());
    }
}
