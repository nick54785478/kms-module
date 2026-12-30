package com.kms.module.infrastructure.adapter.audit;

import com.kms.module.application.port.out.audit.AuditTrailRepositoryPort;
import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditChainEntryRecord;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.application.shared.dto.audit.AuditMetricsSnapshot;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.exception.KmsErrorCode;
import com.kms.module.application.shared.view.audit.AuditChainVerifiedView;
import com.kms.module.infrastructure.audit.CanonicalAuditJsonSerializer;
import com.kms.module.infrastructure.audit.JsonlAuditLogVerifier;
import com.kms.module.infrastructure.persistence.audit.entity.AuditLogEntity;
import com.kms.module.infrastructure.persistence.audit.repository.AuditLogJpaRepository;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;

/**
 * 基於 Spring Data JPA（MySQL / H2）之防竄改雜湊鏈稽核儲存庫適配器（Outbound Adapter）。
 *
 * <p>特色：
 * <ul>
 *   <li><strong>跨重啟無縫續接雜湊鏈</strong>：每次寫入前同步對齊資料表 {@code kms_audit_log} 最新一筆序號與
 *       {@code entryHash}，重啟應用程式後雜湊鏈依舊 100% 連續不斷裂。</li>
 *   <li><strong>資料庫防竄改即時查核</strong>：{@link #verifyChain()} 直接自 MySQL 讀取全量 {@code kms_audit_log}
 *       逐筆重算 SHA-256，即使遭人直接以 SQL 修改或刪除任一筆資料列，皆可當場精準抓出 {@code firstBrokenSequence}。</li>
 *   <li><strong>雙軌分流過濾</strong>：支援透過 {@code kms.persistence.jpa.audit-persist-mode} 選擇持久化
 *       {@code ALL}（全部）、{@code ADMIN_AND_FAILURES}（管理操作＋失敗告警）或 {@code ADMIN_ONLY}。</li>
 * </ul>
 */
public class JpaAuditTrailRepositoryAdapter implements AuditTrailRepositoryPort {

    private final ReentrantLock lock = new ReentrantLock();
    private final AuditLogJpaRepository repository;
    private final String persistMode;

    private boolean initializedFromDb;
    private long latestSequence = 0L;
    private String latestHash = AuditChainEntryRecord.GENESIS_PREV_HASH;

    private long totalOperations = 0L;
    private long successCount = 0L;
    private long failureCount = 0L;
    private long cacheHitCount = 0L;
    private long cacheMissCount = 0L;
    private final Map<String, Long> operationCounts = new LinkedHashMap<>();
    private final Map<String, Long> errorCodeCounts = new LinkedHashMap<>();

    /**
     * 建立 JPA 防竄改雜湊鏈稽核儲存庫適配器。
     *
     * @param repository  Spring Data JPA 稽核儲存庫
     * @param persistMode 寫入資料庫過濾模式（{@code ALL} / {@code ADMIN_AND_FAILURES} / {@code ADMIN_ONLY}）
     */
    public JpaAuditTrailRepositoryAdapter(AuditLogJpaRepository repository, String persistMode) {
        this.repository = Objects.requireNonNull(repository, "repository must not be null");
        this.persistMode = (persistMode == null || persistMode.isBlank())
                ? "ALL"
                : persistMode.trim().toUpperCase(Locale.ROOT);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public AuditChainEntryRecord append(AuditEventRecord event) {
        Objects.requireNonNull(event, "event must not be null");
        lock.lock();
        try {
            ensureInitializedLocked();
            updateMetricsLocked(event);

            if (!shouldPersistToDatabase(event)) {
                String detachedHash = CanonicalAuditJsonSerializer.computeEntryHash(latestHash, event);
                return new AuditChainEntryRecord(Math.max(1L, latestSequence), event, latestHash, detachedHash);
            }

            long nextSeq = latestSequence + 1L;
            String prevHash = latestHash;
            String entryHash = CanonicalAuditJsonSerializer.computeEntryHash(prevHash, event);

            AuditLogEntity entity = new AuditLogEntity(
                    event.eventId(),
                    nextSeq,
                    event.category().name(),
                    event.operation(),
                    event.keyRef(),
                    event.keyVersion(),
                    event.providerId(),
                    event.cacheHit(),
                    event.outcome().name(),
                    event.errorCode() != null ? event.errorCode().name() : null,
                    event.durationMs(),
                    event.timestampMs(),
                    prevHash,
                    entryHash
            );
            repository.saveAndFlush(entity);

            latestSequence = nextSeq;
            latestHash = entryHash;
            return new AuditChainEntryRecord(nextSeq, event, prevHash, entryHash);
        } finally {
            lock.unlock();
        }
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
        lock.lock();
        try {
            ensureInitializedLocked();
            List<AuditLogEntity> allAsc = repository.findAllByOrderBySequenceNumberAsc();
            List<AuditLogEntity> desc = new ArrayList<>(allAsc);
            Collections.reverse(desc);

            List<AuditChainEntryRecord> matched = new ArrayList<>();
            for (AuditLogEntity entity : desc) {
                AuditChainEntryRecord record = toChainRecord(entity);
                AuditEventRecord ev = record.event();
                if (category != null && ev.category() != category) {
                    continue;
                }
                if (operation != null && !operation.equals(ev.operation())) {
                    continue;
                }
                if (keyRef != null && !keyRef.equals(ev.keyRef())) {
                    continue;
                }
                if (outcome != null && ev.outcome() != outcome) {
                    continue;
                }
                if (cacheHit != null && ev.cacheHit() != cacheHit) {
                    continue;
                }
                matched.add(record);
                if (matched.size() >= limit) {
                    break;
                }
            }
            return List.copyOf(matched);
        } finally {
            lock.unlock();
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public long latestSequence() {
        lock.lock();
        try {
            ensureInitializedLocked();
            return latestSequence;
        } finally {
            lock.unlock();
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public String latestEntryHash() {
        lock.lock();
        try {
            ensureInitializedLocked();
            return latestHash;
        } finally {
            lock.unlock();
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public AuditChainVerifiedView verifyChain() {
        lock.lock();
        try {
            List<AuditChainEntryRecord> persisted = repository.findAllByOrderBySequenceNumberAsc().stream()
                    .map(this::toChainRecord)
                    .toList();
            return JsonlAuditLogVerifier.verifyEntries(persisted);
        } finally {
            lock.unlock();
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public AuditMetricsSnapshot getMetricsSnapshot() {
        lock.lock();
        try {
            ensureInitializedLocked();
            long totalCacheChecks = cacheHitCount + cacheMissCount;
            double ratio = (totalCacheChecks == 0L) ? 0.0d : ((double) cacheHitCount / (double) totalCacheChecks);
            return new AuditMetricsSnapshot(
                    totalOperations,
                    successCount,
                    failureCount,
                    cacheHitCount,
                    cacheMissCount,
                    ratio,
                    new LinkedHashMap<>(operationCounts),
                    new LinkedHashMap<>(errorCodeCounts)
            );
        } finally {
            lock.unlock();
        }
    }

    private boolean shouldPersistToDatabase(AuditEventRecord event) {
        return switch (persistMode) {
            case "ADMIN_ONLY" -> event.category() == AuditCategory.ADMIN_ACTIVITY;
            case "ADMIN_AND_FAILURES" -> event.category() == AuditCategory.ADMIN_ACTIVITY
                    || event.outcome() == AuditOutcome.FAILURE;
            default -> true;
        };
    }

    private void ensureInitializedLocked() {
        if (initializedFromDb) {
            return;
        }
        List<AuditLogEntity> existing = repository.findAllByOrderBySequenceNumberAsc();
        for (AuditLogEntity entity : existing) {
            AuditChainEntryRecord rec = toChainRecord(entity);
            latestSequence = rec.sequenceNumber();
            latestHash = rec.entryHash();
            updateMetricsLocked(rec.event());
        }
        initializedFromDb = true;
    }

    private void updateMetricsLocked(AuditEventRecord event) {
        totalOperations++;
        if (event.outcome() == AuditOutcome.SUCCESS) {
            successCount++;
        } else {
            failureCount++;
        }
        if (event.cacheHit()) {
            cacheHitCount++;
        } else {
            cacheMissCount++;
        }
        operationCounts.merge(event.operation(), 1L, Long::sum);
        if (event.errorCode() != null) {
            errorCodeCounts.merge(event.errorCode().name(), 1L, Long::sum);
        }
    }

    private AuditChainEntryRecord toChainRecord(AuditLogEntity entity) {
        AuditEventRecord event = new AuditEventRecord(
                entity.getEventId(),
                AuditCategory.valueOf(entity.getCategory()),
                entity.getOperation(),
                entity.getKeyRef(),
                entity.getKeyVersion(),
                entity.getProviderId(),
                entity.isCacheHit(),
                AuditOutcome.valueOf(entity.getOutcome()),
                entity.getErrorCode() != null ? KmsErrorCode.valueOf(entity.getErrorCode()) : null,
                entity.getDurationMs(),
                entity.getTimestampMs()
        );
        return new AuditChainEntryRecord(
                entity.getSequenceNumber(),
                event,
                entity.getPrevHash(),
                entity.getEntryHash()
        );
    }
}
