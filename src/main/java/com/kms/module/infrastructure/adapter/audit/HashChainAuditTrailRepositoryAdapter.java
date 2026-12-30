package com.kms.module.infrastructure.adapter.audit;

import com.kms.module.application.port.out.audit.AuditTrailRepositoryPort;
import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditChainEntryRecord;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.application.shared.dto.audit.AuditMetricsSnapshot;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.view.audit.AuditChainVerifiedView;
import com.kms.module.infrastructure.audit.HashChainAuditStore;
import java.util.List;
import java.util.Objects;

/**
 * 基於 SHA-256 雜湊鏈與選配 JSONL 之稽核儲存庫適配器（Outbound Adapter）。
 */
public class HashChainAuditTrailRepositoryAdapter implements AuditTrailRepositoryPort {

    private final HashChainAuditStore store;

    /**
     * 建立雜湊鏈稽核儲存庫適配器。
     *
     * @param store 執行緒安全雜湊鏈儲存引擎
     */
    public HashChainAuditTrailRepositoryAdapter(HashChainAuditStore store) {
        this.store = Objects.requireNonNull(store, "store must not be null");
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public AuditChainEntryRecord append(AuditEventRecord event) {
        return store.append(event);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public List<AuditChainEntryRecord> search(
            AuditCategory category,
            String operation,
            String keyRef,
            AuditOutcome outcome,
            Boolean cacheHit,
            int limit
    ) {
        return store.search(category, operation, keyRef, outcome, cacheHit, limit);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public long latestSequence() {
        return store.latestSequence();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public String latestEntryHash() {
        return store.latestEntryHash();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public AuditChainVerifiedView verifyChain() {
        return store.verifyChain();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public AuditMetricsSnapshot getMetricsSnapshot() {
        return store.getMetricsSnapshot();
    }
}
