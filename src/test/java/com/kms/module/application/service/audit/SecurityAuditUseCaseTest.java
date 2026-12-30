package com.kms.module.application.service.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.kms.module.application.assembler.AuditResultAssembler;
import com.kms.module.application.assembler.EnvelopeCryptoResultAssembler;
import com.kms.module.application.assembler.KeyLifecycleResultAssembler;
import com.kms.module.application.port.out.audit.AuditTrailRepositoryPort;
import com.kms.module.application.service.envelope.EnvelopeCryptoCommandService;
import com.kms.module.application.service.key.KeyLifecycleCommandService;
import com.kms.module.application.shared.command.envelope.SealDataCommand;
import com.kms.module.application.shared.command.key.CreateKeyMaterialCommand;
import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.event.audit.AuditEventRecordedEvent;
import com.kms.module.application.shared.exception.AuditRecordingFailedException;
import com.kms.module.application.shared.exception.KmsErrorCode;
import com.kms.module.application.shared.query.audit.GetAuditMetricsQuery;
import com.kms.module.application.shared.query.audit.ListAuditEventsQuery;
import com.kms.module.application.shared.query.audit.VerifyAuditChainQuery;
import com.kms.module.application.shared.security.AadContext;
import com.kms.module.application.shared.security.DekCachePolicy;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.application.shared.view.audit.AuditChainVerifiedView;
import com.kms.module.application.shared.view.audit.AuditMetricsGottenView;
import com.kms.module.application.shared.view.audit.AuditTrailSearchedView;
import com.kms.module.infrastructure.adapter.cache.CaffeineCacheCleanerAdapter;
import com.kms.module.infrastructure.adapter.envelope.CaffeineDekCacheProviderAdapter;
import com.kms.module.infrastructure.adapter.audit.HashChainAuditTrailRepositoryAdapter;
import com.kms.module.infrastructure.adapter.envelope.InMemoryDataKeyGeneratorAdapter;
import com.kms.module.infrastructure.adapter.key.InMemoryKeyLifecycleProviderAdapter;
import com.kms.module.infrastructure.adapter.envelope.JcaTinkLocalAeadEncryptorAdapter;
import com.kms.module.infrastructure.adapter.key.NoopKeyCatalogRepositoryAdapter;
import com.kms.module.infrastructure.adapter.audit.SpringEventAuditPublisherAdapter;
import com.kms.module.infrastructure.adapter.clock.SystemClockProviderAdapter;
import com.kms.module.infrastructure.audit.HashChainAuditStore;
import com.kms.module.infrastructure.audit.JsonlAuditLogVerifier;
import com.kms.module.infrastructure.audit.Slf4jAuditEventListener;
import com.kms.module.infrastructure.audit.Slf4jAuditSink;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.infrastructure.crypto.JcaAndTinkLocalAeadEngine;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.event.EventListener;

/**
 * 模組 08（操作稽核、本地快取命中追蹤、SHA-256 防竄改雜湊鏈與 Fail-Closed）完整 BDD 業務情境測試。
 */
class SecurityAuditUseCaseTest {

    @TempDir
    Path tempDir;

    /**
     * Feature: 雙層稽核填補本地 DEK 快取命中盲區、EDA Spring Event 發布與零機密外洩驗證
     * Scenario: 連續執行兩次 envelope.seal 後，AuditCommandService 同步寫入雜湊鏈並透過 Spring Event 通知監聽器，且 JSONL 檔完全不含明文或密文
     *   Given 一個掛載了 JSONL 防竄改雜湊鏈與 SpringEventAuditPublisherAdapter 的 AuditCommandService、Slf4jAuditEventListener 與自訂訂閱者
     *   When 建立業務金鑰並連續兩次呼叫 envelope.seal 加密機密明文 "TOP-SECRET-CREDIT-CARD-4111"
     *   Then AuditQueryService 查詢結果應含 3 筆雜湊鏈紀錄（key.create 與兩次 envelope.seal）
     *   And Spring Event 訂閱者應依序收到 3 筆已上鏈的 AuditEventRecordedEvent（序號 1、2、3）
     *   And 第二次 envelope.seal 明確標註 cacheHit=true，且 getMetrics 回報 cacheHitCount=1
     *   And verifyChain 驗證通過，且磁碟 JSONL 檔內容完全不含明文與密文片段
     */
    @Test
    void shouldCaptureCacheHitAuditTrailPublishSpringEventsVerifyHashChainAndNeverLeakSecrets() throws Exception {
        Path jsonlPath = tempDir.resolve("kms-audit.jsonl");
        HashChainAuditStore store = new HashChainAuditStore(1000, jsonlPath);
        HashChainAuditTrailRepositoryAdapter repoAdapter = new HashChainAuditTrailRepositoryAdapter(store);
        SystemClockProviderAdapter clock = new SystemClockProviderAdapter();

        List<AuditEventRecordedEvent> capturedSpringEvents = new ArrayList<>();
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.registerBean(Slf4jAuditEventListener.class, () -> new Slf4jAuditEventListener(new Slf4jAuditSink()));
            ctx.registerBean(CapturingHostAuditListener.class, () -> new CapturingHostAuditListener(capturedSpringEvents));
            ctx.refresh();

            AuditCommandService auditCommandService = new AuditCommandService(
                    repoAdapter,
                    new SpringEventAuditPublisherAdapter(ctx),
                    clock,
                    true
            );
            AuditQueryService auditQueryService = new AuditQueryService(repoAdapter, new AuditResultAssembler());

            InMemoryBarrierStore barrier = new InMemoryBarrierStore();
            BarrierProviderInitializedResult init = barrier.initialize(1, 1);
            barrier.unseal(init.unsealShares().get(0));
            InMemoryKeyStore keyStore = new InMemoryKeyStore(barrier);
            ZeroizingCaffeineCache cache = new ZeroizingCaffeineCache(64, Duration.ofMinutes(5));

            KeyLifecycleCommandService keyService = new KeyLifecycleCommandService(
                    new InMemoryKeyLifecycleProviderAdapter(keyStore),
                    new NoopKeyCatalogRepositoryAdapter(),
                    new CaffeineCacheCleanerAdapter(cache),
                    auditCommandService,
                    clock,
                    new KeyLifecycleResultAssembler()
            );
            DekCachePolicy dekPolicy = DekCachePolicy.defaultPolicy();
            EnvelopeCryptoCommandService envelopeService = new EnvelopeCryptoCommandService(
                    new InMemoryDataKeyGeneratorAdapter(keyStore),
                    new CaffeineDekCacheProviderAdapter(cache, dekPolicy, clock),
                    new JcaTinkLocalAeadEncryptorAdapter(new JcaAndTinkLocalAeadEngine()),
                    auditCommandService,
                    clock,
                    new EnvelopeCryptoResultAssembler(),
                    dekPolicy
            );

            KeyRef kek = KeyRef.parse("keys/audit-payment-kek");
            keyService.createKey(new CreateKeyMaterialCommand(
                    kek,
                    new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                    false
            ));

            String sensitivePlaintext = "TOP-SECRET-CREDIT-CARD-4111";
            AadContext aad = AadContext.of(Map.of("tenant", "t-audit"));
            try (SecretBytes pt1 = SecretBytes.fromUtf8(sensitivePlaintext)) {
                envelopeService.seal(new SealDataCommand(kek, pt1, aad));
            }
            try (SecretBytes pt2 = SecretBytes.fromUtf8(sensitivePlaintext)) {
                envelopeService.seal(new SealDataCommand(kek, pt2, aad));
            }

            // Verify EDA Spring Event delivery order and chained integrity
            assertThat(capturedSpringEvents).hasSize(3);
            assertThat(capturedSpringEvents).extracting(e -> e.chainEntry().sequenceNumber())
                    .containsExactly(1L, 2L, 3L);
            assertThat(capturedSpringEvents.get(2).chainEntry().event().cacheHit()).isTrue();

            AuditTrailSearchedView allEvents = auditQueryService.listEvents(ListAuditEventsQuery.defaultQuery());
            assertThat(allEvents.totalReturned()).isEqualTo(3);
            assertThat(allEvents.latestSequence()).isEqualTo(3L);

            AuditTrailSearchedView cacheHits = auditQueryService.listEvents(
                    new ListAuditEventsQuery(AuditCategory.DATA_ACCESS, "envelope.seal", null, AuditOutcome.SUCCESS, true, 10)
            );
            assertThat(cacheHits.totalReturned()).isEqualTo(1);
            assertThat(cacheHits.entries().get(0).event().cacheHit()).isTrue();

            AuditMetricsGottenView metrics = auditQueryService.getMetrics(new GetAuditMetricsQuery());
            assertThat(metrics.totalOperations()).isEqualTo(3L);
            assertThat(metrics.successCount()).isEqualTo(3L);
            assertThat(metrics.cacheHitCount()).isEqualTo(1L);
            assertThat(metrics.operationCounts()).containsEntry("envelope.seal", 2L);

            AuditChainVerifiedView verified = auditQueryService.verifyChain(new VerifyAuditChainQuery());
            assertThat(verified.valid()).isTrue();
            assertThat(verified.verifiedCount()).isEqualTo(3L);
            assertThat(verified.firstBrokenSequence()).isNull();

            String rawJsonl = Files.readString(jsonlPath, StandardCharsets.UTF_8);
            assertThat(rawJsonl).doesNotContain(sensitivePlaintext);
            assertThat(rawJsonl).doesNotContain("kms:v1:");
            assertThat(rawJsonl).doesNotContain("vault:v1:");
        }
    }

    /**
     * Feature: 高併發 JSONL 雜湊鏈寫入、重啟續寫與離線防竄改／防刪行偵測
     * Scenario: 10 條執行緒併發寫入 500 筆稽核事件後驗證全數通過，手動竄改 1 字元或刪除 1 行精準回報異常序號
     *   Given 一個指向暫存 JSONL 檔案的 HashChainAuditStore
     *   When 10 條執行緒併發寫入共 500 筆稽核事件並模擬重啟續寫第 501 筆
     *   Then JsonlAuditLogVerifier.verifyFile 應驗證 501 筆全部完整通過（valid=true）
     *   When 手動竄改第 250 行中的 1 個字元
     *   Then 驗證應失敗並精準回報 firstBrokenSequence=250
     *   When 從乾淨備份中刪除第 100 行
     *   Then 驗證應失敗並精準回報 firstBrokenSequence=100
     */
    @Test
    void shouldMaintainUnbrokenHashChainUnderConcurrencyAndDetectTamperingOrDeletion() throws Exception {
        Path jsonlPath = tempDir.resolve("concurrent-audit.jsonl");
        HashChainAuditStore store = new HashChainAuditStore(1000, jsonlPath);

        int threads = 10;
        int perThread = 50;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            List<Callable<Void>> tasks = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                final int threadIdx = t;
                tasks.add(() -> {
                    for (int i = 0; i < perThread; i++) {
                        AuditEventRecord ev = new AuditEventRecord(
                                UUID.randomUUID().toString(),
                                AuditCategory.DATA_ACCESS,
                                "envelope.seal",
                                "keys/concurrent-key-" + threadIdx,
                                1,
                                "openbao",
                                (i % 2 == 0),
                                AuditOutcome.SUCCESS,
                                null,
                                2L,
                                1_700_000_000_000L + i
                        );
                        store.append(ev);
                    }
                    return null;
                });
            }
            for (Future<Void> f : pool.invokeAll(tasks)) {
                f.get();
            }
        } finally {
            pool.shutdownNow();
        }

        // Simulate restart resuming existing JSONL file and appending entry #501
        HashChainAuditStore resumedStore = new HashChainAuditStore(1000, jsonlPath);
        resumedStore.append(new AuditEventRecord(
                UUID.randomUUID().toString(),
                AuditCategory.ADMIN_ACTIVITY,
                "key.rotate",
                "keys/concurrent-key-0",
                2,
                "openbao",
                false,
                AuditOutcome.SUCCESS,
                null,
                5L,
                1_700_000_099_000L
        ));

        AuditChainVerifiedView validResult = JsonlAuditLogVerifier.verifyFile(jsonlPath);
        assertThat(validResult.valid()).isTrue();
        assertThat(validResult.verifiedCount()).isEqualTo(501L);

        List<String> originalLines = Files.readAllLines(jsonlPath, StandardCharsets.UTF_8);
        assertThat(originalLines).hasSize(501);

        // Tamper 1 character on line #250 (index 249)
        List<String> tamperedLines = new ArrayList<>(originalLines);
        tamperedLines.set(249, tamperedLines.get(249).replace("\"openbao\"", "\"openba0\""));
        Path tamperedPath = tempDir.resolve("tampered-audit.jsonl");
        Files.write(tamperedPath, tamperedLines, StandardCharsets.UTF_8);

        AuditChainVerifiedView tamperedResult = JsonlAuditLogVerifier.verifyFile(tamperedPath);
        assertThat(tamperedResult.valid()).isFalse();
        assertThat(tamperedResult.firstBrokenSequence()).isEqualTo(250L);
        assertThat(tamperedResult.failureReason()).contains("entryHash mismatch");

        // Delete line #100 (index 99)
        List<String> deletedLines = new ArrayList<>(originalLines);
        deletedLines.remove(99);
        Path deletedPath = tempDir.resolve("deleted-audit.jsonl");
        Files.write(deletedPath, deletedLines, StandardCharsets.UTF_8);

        AuditChainVerifiedView deletedResult = JsonlAuditLogVerifier.verifyFile(deletedPath);
        assertThat(deletedResult.valid()).isFalse();
        assertThat(deletedResult.firstBrokenSequence()).isEqualTo(100L);
    }

    /**
     * Feature: Fail-Closed 稽核失敗中止保護與未上鏈不發布事件保證
     * Scenario: 啟用 failClosed=true 且底層雜湊鏈儲存失敗時，原業務操作必須中止並拋出 AuditRecordingFailedException，且不可發布 EDA 事件
     *   Given 一個 failClosed=true 且模擬磁碟滿載拋錯的 AuditTrailRepositoryPort 搭配 AuditCommandService
     *   When 呼叫 createKey 建立金鑰
     *   Then 應拋出 AuditRecordingFailedException 且 errorCode 為 AUDIT_HOOK_FAILED
     *   And AuditEventPublisherPort 發布次數必為 0（不可發布未成功上鏈之事件）
     */
    @Test
    void shouldAbortOperationAndNotPublishEventWhenAuditFailsInFailClosedMode() {
        InMemoryBarrierStore barrier = new InMemoryBarrierStore();
        BarrierProviderInitializedResult init = barrier.initialize(1, 1);
        barrier.unseal(init.unsealShares().get(0));
        InMemoryKeyStore keyStore = new InMemoryKeyStore(barrier);
        SystemClockProviderAdapter clock = new SystemClockProviderAdapter();

        AuditTrailRepositoryPort failingRepo = Mockito.mock(AuditTrailRepositoryPort.class);
        Mockito.when(failingRepo.append(Mockito.any())).thenThrow(new IllegalStateException("Simulated audit disk full"));
        AtomicInteger publishCount = new AtomicInteger(0);
        AuditCommandService failClosedAuditService = new AuditCommandService(
                failingRepo,
                event -> publishCount.incrementAndGet(),
                clock,
                true
        );

        KeyLifecycleCommandService failClosedService = new KeyLifecycleCommandService(
                new InMemoryKeyLifecycleProviderAdapter(keyStore),
                new NoopKeyCatalogRepositoryAdapter(),
                new CaffeineCacheCleanerAdapter(new ZeroizingCaffeineCache(16, Duration.ofMinutes(5))),
                failClosedAuditService,
                clock,
                new KeyLifecycleResultAssembler()
        );

        assertThatThrownBy(() -> failClosedService.createKey(new CreateKeyMaterialCommand(
                KeyRef.parse("keys/fail-closed-test"),
                new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                false
        ))).isInstanceOf(AuditRecordingFailedException.class)
                .extracting(ex -> ((AuditRecordingFailedException) ex).getErrorCode())
                .isEqualTo(KmsErrorCode.AUDIT_HOOK_FAILED);
        assertThat(publishCount.get()).isZero();
    }

    /**
     * 模擬宿主系統自訂之 Spring Event 訂閱者，驗證無侵入接收 {@link AuditEventRecordedEvent}。
     */
    static class CapturingHostAuditListener {

        private final List<AuditEventRecordedEvent> captured;

        CapturingHostAuditListener(List<AuditEventRecordedEvent> captured) {
            this.captured = captured;
        }

        @EventListener
        public void onAudit(AuditEventRecordedEvent event) {
            captured.add(event);
        }
    }
}
