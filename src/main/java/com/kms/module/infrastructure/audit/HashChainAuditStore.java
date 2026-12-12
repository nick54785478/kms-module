package com.kms.module.infrastructure.audit;

import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditChainEntryRecord;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.application.shared.dto.audit.AuditMetricsSnapshot;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.view.audit.AuditChainVerifiedView;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;

/**
 * 執行緒安全之 SHA-256 雜湊鏈稽核儲存庫與選配 JSONL 檔案寫入引擎。
 *
 * <p>透過單一 {@link ReentrantLock} 確保高併發寫入下「分配序號 → 計算 {@code prevHash → entryHash} →
 * 寫入記憶體與 JSONL 檔案」為嚴格原子操作，杜絕併發交錯導致雜湊鏈斷裂。
 */
public class HashChainAuditStore {

    private final ReentrantLock lock = new ReentrantLock();
    private final int maxInMemoryEntries;
    private final Path jsonlFile;

    private final Deque<AuditChainEntryRecord> entries = new ArrayDeque<>();
    private long sequenceCounter = 0L;
    private String lastHash = AuditChainEntryRecord.GENESIS_PREV_HASH;

    private long totalOperations = 0L;
    private long successCount = 0L;
    private long failureCount = 0L;
    private long cacheHitCount = 0L;
    private long cacheMissCount = 0L;
    private final Map<String, Long> operationCounts = new LinkedHashMap<>();
    private final Map<String, Long> errorCodeCounts = new LinkedHashMap<>();

    /**
     * 建立純記憶體防竄改雜湊鏈儲存庫（不寫磁碟 JSONL 檔）。
     *
     * @param maxInMemoryEntries 記憶體保留最大條目數
     */
    public HashChainAuditStore(int maxInMemoryEntries) {
        this(maxInMemoryEntries, null);
    }

    /**
     * 建立支援選配 JSONL 檔案落盤之防竄改雜湊鏈儲存庫。
     *
     * @param maxInMemoryEntries 記憶體保留最大條目數
     * @param jsonlFile          選填之 JSONL 稽核檔案路徑（{@code null} 表示僅存記憶體）
     */
    public HashChainAuditStore(int maxInMemoryEntries, Path jsonlFile) {
        if (maxInMemoryEntries < 1) {
            throw new IllegalArgumentException("maxInMemoryEntries must be >= 1");
        }
        this.maxInMemoryEntries = maxInMemoryEntries;
        this.jsonlFile = jsonlFile;
        resumeExistingJsonlIfPresent();
    }

    /**
     * 原子追加一筆稽核事件至雜湊鏈（並依設定寫入 JSONL 檔案）。
     *
     * @param event 白名單脫敏稽核事件
     * @return 追加後之 {@link AuditChainEntryRecord}
     */
    public AuditChainEntryRecord append(AuditEventRecord event) {
        Objects.requireNonNull(event, "event must not be null");
        lock.lock();
        try {
            long nextSeq = sequenceCounter + 1L;
            String prevHash = lastHash;
            String entryHash = CanonicalAuditJsonSerializer.computeEntryHash(prevHash, event);
            AuditChainEntryRecord record = new AuditChainEntryRecord(nextSeq, event, prevHash, entryHash);

            if (jsonlFile != null) {
                appendJsonlLine(record);
            }

            sequenceCounter = nextSeq;
            lastHash = entryHash;
            entries.addLast(record);
            while (entries.size() > maxInMemoryEntries) {
                entries.removeFirst();
            }
            updateMetricsLocked(event);
            return record;
        } finally {
            lock.unlock();
        }
    }

    /**
     * 依複合條件查詢近期稽核紀錄（由最新到最舊排序）。
     *
     * @param category  選填雙軌分類
     * @param operation 選填操作名稱
     * @param keyRef    選填邏輯金鑰路徑
     * @param outcome   選填執行結果
     * @param cacheHit  選填本地快取命中標記
     * @param limit     筆數上限
     * @return 符合條件之稽核雜湊鏈清單
     */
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
            List<AuditChainEntryRecord> snapshot = new ArrayList<>(entries);
            Collections.reverse(snapshot);
            List<AuditChainEntryRecord> matched = new ArrayList<>();
            for (AuditChainEntryRecord entry : snapshot) {
                AuditEventRecord ev = entry.event();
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
                matched.add(entry);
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
     * 取得目前最新序號。
     *
     * @return 最新序號
     */
    public long latestSequence() {
        lock.lock();
        try {
            return sequenceCounter;
        } finally {
            lock.unlock();
        }
    }

    /**
     * 取得目前頂端雜湊值。
     *
     * @return 頂端雜湊
     */
    public String latestEntryHash() {
        lock.lock();
        try {
            return lastHash;
        } finally {
            lock.unlock();
        }
    }

    /**
     * 驗證整條稽核雜湊鏈之完整性（若配置 JSONL 檔則以實際磁碟檔案進行完整驗證）。
     *
     * @return {@link AuditChainVerifiedView}
     */
    public AuditChainVerifiedView verifyChain() {
        lock.lock();
        try {
            if (jsonlFile != null && Files.exists(jsonlFile)) {
                return JsonlAuditLogVerifier.verifyFile(jsonlFile);
            }
            return JsonlAuditLogVerifier.verifyEntries(new ArrayList<>(entries));
        } finally {
            lock.unlock();
        }
    }

    /**
     * 取得目前營運觀測指標快照。
     *
     * @return {@link AuditMetricsSnapshot}
     */
    public AuditMetricsSnapshot getMetricsSnapshot() {
        lock.lock();
        try {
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

    private void appendJsonlLine(AuditChainEntryRecord record) {
        try {
            Path parent = jsonlFile.toAbsolutePath().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            String line = CanonicalAuditJsonSerializer.toJsonLine(record) + "\n";
            Files.writeString(
                    jsonlFile,
                    line,
                    StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.APPEND
            );
        } catch (IOException ex) {
            throw new UncheckedIOException("Failed to append audit record to JSONL file: " + jsonlFile, ex);
        }
    }

    private void resumeExistingJsonlIfPresent() {
        if (jsonlFile == null || !Files.exists(jsonlFile)) {
            return;
        }
        try (BufferedReader reader = Files.newBufferedReader(jsonlFile, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isBlank()) {
                    continue;
                }
                AuditChainEntryRecord entry = CanonicalAuditJsonSerializer.fromJsonLine(line);
                sequenceCounter = entry.sequenceNumber();
                lastHash = entry.entryHash();
                entries.addLast(entry);
                while (entries.size() > maxInMemoryEntries) {
                    entries.removeFirst();
                }
                updateMetricsLocked(entry.event());
            }
        } catch (IOException ex) {
            throw new UncheckedIOException("Failed to resume existing JSONL audit file: " + jsonlFile, ex);
        }
    }
}
