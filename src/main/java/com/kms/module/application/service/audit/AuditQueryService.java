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
     * 依複合篩選條件查詢防竄改雜湊鏈稽核紀錄，並附帶目前最新序號與鏈頭雜湊值。
     *
     * @param query 查詢條件（可依分類、操作代號、金鑰路徑、成敗結果、是否命中快取與回傳筆數篩選；為 {@code null} 時採用預設條件）
     * @return {@link AuditTrailSearchedView}（含篩選後之雜湊鏈條目清單、最新序號與最新 {@code entryHash}）
     */
    @Override
    public AuditTrailSearchedView listEvents(ListAuditEventsQuery query) {
        // 若未提供查詢條件則套用系統預設查詢（例如預設筆數上限）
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
     * 從創世紀錄起逐筆重新計算並驗證整條 SHA-256 稽核雜湊鏈之完整性（含序號連續性與防竄改檢查）。
     *
     * @param query 驗證查詢物件
     * @return {@link AuditChainVerifiedView}（含是否通過驗證、已驗證筆數、首筆異常序號與失敗原因）
     */
    @Override
    public AuditChainVerifiedView verifyChain(VerifyAuditChainQuery query) {
        return auditTrailRepositoryPort.verifyChain();
    }

    /**
     * 取得目前稽核儲存庫的即時營運觀測指標快照（總操作數、成敗分佈、本地快取命中率與各錯誤碼統計）。
     *
     * @param query 指標查詢物件
     * @return {@link AuditMetricsGottenView}
     */
    @Override
    public AuditMetricsGottenView getMetrics(GetAuditMetricsQuery query) {
        return assembler.toMetricsView(auditTrailRepositoryPort.getMetricsSnapshot());
    }
}
