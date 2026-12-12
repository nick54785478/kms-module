package com.kms.module.application.service.envelope;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.kms.module.application.assembler.BarrierResultAssembler;
import com.kms.module.application.assembler.EnvelopeCryptoResultAssembler;
import com.kms.module.application.assembler.KeyLifecycleResultAssembler;
import com.kms.module.application.port.out.envelope.DataKeyGeneratorPort;
import com.kms.module.application.service.barrier.BarrierCommandService;
import com.kms.module.application.service.key.KeyLifecycleCommandService;
import com.kms.module.application.shared.command.barrier.SealBarrierCommand;
import com.kms.module.application.shared.command.envelope.OpenDataCommand;
import com.kms.module.application.shared.command.envelope.OpenStreamCommand;
import com.kms.module.application.shared.command.envelope.SealDataCommand;
import com.kms.module.application.shared.command.envelope.SealStreamCommand;
import com.kms.module.application.shared.command.key.CreateKeyMaterialCommand;
import com.kms.module.application.shared.command.key.RotateKeyCommand;
import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.application.shared.dto.envelope.DataOpenedResult;
import com.kms.module.application.shared.dto.envelope.DataSealedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.dto.provider.DataKeyGeneratedProviderResult;
import com.kms.module.application.shared.exception.IntegrityCheckFailedException;
import com.kms.module.application.shared.security.AadContext;
import com.kms.module.application.shared.security.DekCachePolicy;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.adapter.CaffeineCacheCleanerAdapter;
import com.kms.module.infrastructure.adapter.CaffeineDekCacheProviderAdapter;
import com.kms.module.infrastructure.adapter.InMemoryBarrierProviderAdapter;
import com.kms.module.infrastructure.adapter.InMemoryDataKeyGeneratorAdapter;
import com.kms.module.infrastructure.adapter.InMemoryKeyLifecycleProviderAdapter;
import com.kms.module.infrastructure.adapter.JcaTinkLocalAeadEncryptorAdapter;
import com.kms.module.infrastructure.adapter.NoopKeyCatalogRepositoryAdapter;
import com.kms.module.infrastructure.cache.CaffeineDekCacheEntry;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.infrastructure.crypto.JcaAndTinkLocalAeadEngine;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * 模組 04（Envelope &amp; Stream Encryption）全部 4 個 UseCase 與安全快取／Tink 串流攻防 BDD 測試。
 */
class EnvelopeCryptoUseCaseTest {

    private InMemoryBarrierStore barrierStore;
    private InMemoryKeyStore keyStore;
    private ZeroizingCaffeineCache sharedCache;
    private AtomicLong clockMs;
    private AtomicInteger generateDataKeyCalls;
    private List<AuditEventRecord> auditEvents;
    private BarrierCommandService barrierService;
    private KeyLifecycleCommandService keyLifecycleService;
    private EnvelopeCryptoCommandService envelopeService;
    private BarrierProviderInitializedResult barrierInit;

    @BeforeEach
    void setUp() {
        this.barrierStore = new InMemoryBarrierStore();
        this.keyStore = new InMemoryKeyStore(barrierStore);
        this.sharedCache = new ZeroizingCaffeineCache(64, Duration.ofMinutes(10));
        this.clockMs = new AtomicLong(1_700_000_000_000L);
        this.generateDataKeyCalls = new AtomicInteger(0);
        this.auditEvents = new ArrayList<>();

        CaffeineCacheCleanerAdapter cacheCleaner = new CaffeineCacheCleanerAdapter(sharedCache);
        this.barrierService = new BarrierCommandService(
                new InMemoryBarrierProviderAdapter(barrierStore),
                cacheCleaner,
                event -> {
                },
                clockMs::get,
                new BarrierResultAssembler(),
                false
        );
        this.keyLifecycleService = new KeyLifecycleCommandService(
                new InMemoryKeyLifecycleProviderAdapter(keyStore),
                new NoopKeyCatalogRepositoryAdapter(),
                cacheCleaner,
                event -> {
                },
                clockMs::get,
                new KeyLifecycleResultAssembler(),
                false
        );

        this.envelopeService = buildEnvelopeService(DekCachePolicy.defaultPolicy());

        this.barrierInit = barrierStore.initialize(3, 2);
        barrierStore.unseal(barrierInit.unsealShares().get(0));
        barrierStore.unseal(barrierInit.unsealShares().get(1));
    }

    private EnvelopeCryptoCommandService buildEnvelopeService(DekCachePolicy policy) {
        DataKeyGeneratorPort rawGenerator = new InMemoryDataKeyGeneratorAdapter(keyStore);
        DataKeyGeneratorPort countingGenerator = new DataKeyGeneratorPort() {
            @Override
            public String providerId() {
                return rawGenerator.providerId();
            }

            @Override
            public DataKeyGeneratedProviderResult generateDataKey(KeyRef keyRef) {
                generateDataKeyCalls.incrementAndGet();
                return rawGenerator.generateDataKey(keyRef);
            }

            @Override
            public SecretBytes decryptDataKey(KeyRef keyRef, int keyVersion, byte[] encryptedDek) {
                return rawGenerator.decryptDataKey(keyRef, keyVersion, encryptedDek);
            }
        };

        return new EnvelopeCryptoCommandService(
                countingGenerator,
                new CaffeineDekCacheProviderAdapter(sharedCache, policy, clockMs::get),
                new JcaTinkLocalAeadEncryptorAdapter(new JcaAndTinkLocalAeadEngine()),
                auditEvents::add,
                clockMs::get,
                new EnvelopeCryptoResultAssembler(),
                policy,
                false
        );
    }

    private KeyRef createAesKey(String path) {
        KeyRef ref = KeyRef.parse(path);
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                ref,
                new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                false
        ));
        return ref;
    }

    /**
     * Feature: 單筆信封加解密（支援 0-byte 空明文、UTF-8 個資與多 MB 負載）
     * Scenario: 對空明文、UTF-8 字串與 2 MB 隨機資料執行 seal 與 open 往返驗證
     *   Given 一把已建立之 AES-256-GCM 對稱 KEK
     *   When 分別對 0-byte、UTF-8 字串與 2 MB 隨機二進位資料執行 seal 並 open
     *   Then 輸出密文皆以 kms:v1: 開頭，且還原明文位元組與原始資料 100% 一致
     */
    @Test
    void shouldSealAndOpenEmptyUtf8AndMultiMegabytePayloads() {
        KeyRef kek = createAesKey("keys/envelope-payloads");
        AadContext aad = AadContext.of("scope", "pii");

        // 0-byte empty plaintext
        try (SecretBytes empty = SecretBytes.fromBytes(new byte[0])) {
            DataSealedResult sealed = envelopeService.seal(new SealDataCommand(kek, empty, aad));
            assertThat(sealed.encodedCiphertext()).startsWith("kms:v1:");
            DataOpenedResult opened = envelopeService.open(new OpenDataCommand(sealed.encodedCiphertext(), aad));
            try (SecretBytes pt = opened.plaintext()) {
                assertThat(pt.length()).isZero();
            }
        }

        // UTF-8 PII
        try (SecretBytes pii = SecretBytes.fromUtf8("王小明 A123456789")) {
            DataSealedResult sealed = envelopeService.seal(new SealDataCommand(kek, pii, aad));
            assertThat(sealed.dekCacheHit()).isTrue();
            DataOpenedResult opened = envelopeService.open(new OpenDataCommand(sealed.encodedCiphertext(), aad));
            try (SecretBytes pt = opened.plaintext()) {
                String text = pt.expose(b -> new String(b, StandardCharsets.UTF_8));
                assertThat(text).isEqualTo("王小明 A123456789");
            }
        }

        // 2 MB payload (exceeds Module 03 64 KiB cap seamlessly)
        byte[] twoMb = new byte[2 * 1024 * 1024];
        new SecureRandom().nextBytes(twoMb);
        try (SecretBytes large = SecretBytes.fromBytes(twoMb)) {
            DataSealedResult sealed = envelopeService.seal(new SealDataCommand(kek, large, aad));
            DataOpenedResult opened = envelopeService.open(new OpenDataCommand(sealed.encodedCiphertext(), aad));
            try (SecretBytes pt = opened.plaintext()) {
                assertThat(pt.copyOut()).isEqualTo(twoMb);
            }
        }
    }

    /**
     * Feature: DEK 三維安全快取配額（1,000 筆上限、位元組總量上限、TTL 過期與自動清零）
     * Scenario: 連續加密 1,000 筆僅申請 1 次 DataKey；第 1,001 筆自動換發新 DEK 並清零舊 DEK，
     *           且驗證 MaxBytes 與 TTL 觸發時皆自動驅逐並清零
     *   Given 預設策略（1,000 筆 / 64 MiB / 5 分鐘）與短配額策略
     *   When 連續加密 1,001 筆紀錄，並測試超量位元組與時間推進逾時
     *   Then 前 1,000 筆僅觸發 1 次 generateDataKey，第 1,001 筆觸發第 2 次且舊快取條目已 zeroized
     *   And 超過 MaxBytes 或 TTL 時同樣觸發重新申請並將舊 DEK 徹底清零
     */
    @Test
    void shouldEnforceThreeDimensionalDekCacheLimitsAndZeroizeEvictedDek() {
        KeyRef kek = createAesKey("keys/cache-quota-kek");
        AadContext aad = AadContext.of("batch", "perf");

        CaffeineDekCacheEntry firstEntry = null;
        try (SecretBytes pt = SecretBytes.fromUtf8("record-data")) {
            for (int i = 1; i <= 1_000; i++) {
                DataSealedResult res = envelopeService.seal(new SealDataCommand(kek, pt, aad));
                assertThat(res.dekCacheHit()).isEqualTo(i > 1);
                if (i == 1) {
                    firstEntry = (CaffeineDekCacheEntry) sharedCache.get("dek:v1:keys/cache-quota-kek");
                    assertThat(firstEntry).isNotNull();
                    assertThat(firstEntry.isZeroized()).isFalse();
                }
            }
            assertThat(generateDataKeyCalls.get()).isEqualTo(1);

            // 1,001st message exceeds MaxMessages -> evict & zeroize old DEK, generate 2nd DEK
            DataSealedResult call1001 = envelopeService.seal(new SealDataCommand(kek, pt, aad));
            assertThat(call1001.dekCacheHit()).isFalse();
            assertThat(generateDataKeyCalls.get()).isEqualTo(2);
            assertThat(firstEntry.isZeroized()).isTrue();
        }

        // Verify TTL expiration evicts & zeroizes
        CaffeineDekCacheEntry secondEntry = (CaffeineDekCacheEntry) sharedCache.get("dek:v1:keys/cache-quota-kek");
        assertThat(secondEntry).isNotNull();
        clockMs.addAndGet(Duration.ofMinutes(6).toMillis());
        try (SecretBytes pt = SecretBytes.fromUtf8("after-ttl")) {
            DataSealedResult afterTtl = envelopeService.seal(new SealDataCommand(kek, pt, aad));
            assertThat(afterTtl.dekCacheHit()).isFalse();
            assertThat(generateDataKeyCalls.get()).isEqualTo(3);
            assertThat(secondEntry.isZeroized()).isTrue();
        }

        // Verify MaxBytes eviction & zeroization
        EnvelopeCryptoCommandService smallByteLimitService = buildEnvelopeService(
                new DekCachePolicy(true, Duration.ofMinutes(5), 100, 100)
        );
        KeyRef byteKek = createAesKey("keys/byte-limit-kek");
        try (SecretBytes chunk60 = SecretBytes.fromBytes(new byte[60])) {
            DataSealedResult r1 = smallByteLimitService.seal(new SealDataCommand(byteKek, chunk60, aad));
            assertThat(r1.dekCacheHit()).isFalse();
            CaffeineDekCacheEntry byteEntry = (CaffeineDekCacheEntry) sharedCache.get("dek:v1:keys/byte-limit-kek");
            // 60 + 60 = 120 > 100 maxBytes -> forces new DEK & zeroizes old one
            DataSealedResult r2 = smallByteLimitService.seal(new SealDataCommand(byteKek, chunk60, aad));
            assertThat(r2.dekCacheHit()).isFalse();
            assertThat(byteEntry.isZeroized()).isTrue();
        }
    }

    /**
     * Feature: 共用快取 DEK 下之 BoundAAD 紀錄隔離與跨模組快取清零聯動
     * Scenario: 紀錄 A 與 B 共用同把快取 DEK 時交換 AAD 解密必失敗；
     *           且執行 key.rotate 或 barrier.seal 後本地 DEK 快取即時失效清零
     *   Given 已命中同一把快取 DEK 加密之紀錄 A 與紀錄 B
     *   When 以紀錄 B 之 AAD 嘗試解開紀錄 A 密文
     *   Then 拋出 IntegrityCheckFailedException
     *   When 執行 rotateKey 升至 v2 並再次 seal
     *   Then 舊 v1 快取 DEK 立即清零，新密文改由 v2 加密且 cacheHit=false
     *   When 執行 barrier.seal()
     *   Then 快取中所有 DEK 皆立即清零
     */
    @Test
    void shouldIsolateSharedDekRecordsByBoundAadAndInvalidateCacheOnRotateAndBarrierSeal() {
        KeyRef kek = createAesKey("keys/shared-dek-kek");
        AadContext aadA = AadContext.of(Map.of("tenant", "t01", "userId", "u1"));
        AadContext aadB = AadContext.of(Map.of("tenant", "t01", "userId", "u2"));

        DataSealedResult sealedA;
        DataSealedResult sealedB;
        try (SecretBytes ptA = SecretBytes.fromUtf8("secret-A");
             SecretBytes ptB = SecretBytes.fromUtf8("secret-B")) {
            sealedA = envelopeService.seal(new SealDataCommand(kek, ptA, aadA));
            sealedB = envelopeService.seal(new SealDataCommand(kek, ptB, aadB));
        }
        assertThat(sealedA.dekCacheHit()).isFalse();
        assertThat(sealedB.dekCacheHit()).isTrue();

        assertThatThrownBy(() -> envelopeService.open(new OpenDataCommand(sealedA.encodedCiphertext(), aadB)))
                .isInstanceOf(IntegrityCheckFailedException.class);
        assertThatThrownBy(() -> envelopeService.open(new OpenDataCommand(sealedB.encodedCiphertext(), aadA)))
                .isInstanceOf(IntegrityCheckFailedException.class);

        CaffeineDekCacheEntry v1Entry = (CaffeineDekCacheEntry) sharedCache.get("dek:v1:keys/shared-dek-kek");
        keyLifecycleService.rotateKey(new RotateKeyCommand(kek));
        assertThat(v1Entry.isZeroized()).isTrue();

        try (SecretBytes ptC = SecretBytes.fromUtf8("secret-after-rotate")) {
            DataSealedResult sealedV2 = envelopeService.seal(new SealDataCommand(kek, ptC, aadA));
            assertThat(sealedV2.dekCacheHit()).isFalse();
            assertThat(sealedV2.keyVersion()).isEqualTo(2);
        }

        CaffeineDekCacheEntry v2Entry = (CaffeineDekCacheEntry) sharedCache.get("dek:v1:keys/shared-dek-kek");
        barrierService.seal(new SealBarrierCommand("emergency-lock"));
        assertThat(v2Entry.isZeroized()).isTrue();
    }

    /**
     * Feature: Google Tink StreamingAead 大檔案分塊串流加密與防竄改／防截斷／防重排驗證
     * Scenario: 對多分塊串流執行加密與還原，並驗證截斷尾端、修改中間 1 byte、調換區塊與錯誤 AAD 皆拋出 IntegrityCheckFailedException
     *   Given 一份 256 KiB 隨機二進位資料（以 16 KiB 分塊共 16 個分塊）與專屬串流加密命令
     *   When 執行 wrapEncryptingStream 與 wrapDecryptingStream
     *   Then 每次串流皆獨立申請專屬 DEK（不進快取），正常解密還原 100% 相同位元組
     *   And 對密文串流進行截斷、修改中間 1 byte、交換兩區塊內容或傳入錯誤 AAD，皆必拋出 IntegrityCheckFailedException
     */
    @Test
    void shouldStreamEncryptDecryptAndRejectTruncationTamperingReorderingAndWrongAad() throws Exception {
        KeyRef kek = createAesKey("keys/stream-file-kek");
        AadContext aad = AadContext.of("fileId", "report-2026.pdf");
        int chunkSize = 16 * 1024;
        byte[] originalFile = new byte[256 * 1024 + 37];
        new SecureRandom().nextBytes(originalFile);

        ByteArrayOutputStream encryptedBytesOut = new ByteArrayOutputStream();
        try (OutputStream encStream = envelopeService.wrapEncryptingStream(
                new SealStreamCommand(kek, aad, chunkSize),
                encryptedBytesOut
        )) {
            encStream.write(originalFile);
        }
        // Stream DEK must never be cached
        assertThat(sharedCache.get("dek:v1:keys/stream-file-kek")).isNull();

        byte[] ciphertextFile = encryptedBytesOut.toByteArray();

        // 1. Normal decrypt
        ByteArrayOutputStream decryptedOut = new ByteArrayOutputStream();
        try (InputStream decStream = envelopeService.wrapDecryptingStream(
                new OpenStreamCommand(aad),
                new ByteArrayInputStream(ciphertextFile)
        )) {
            decStream.transferTo(decryptedOut);
        }
        assertThat(decryptedOut.toByteArray()).isEqualTo(originalFile);

        // 2. Truncated tail attack
        byte[] truncated = Arrays.copyOf(ciphertextFile, ciphertextFile.length - 10);
        assertThatThrownBy(() -> drainDecryptedStream(aad, truncated))
                .isInstanceOf(IntegrityCheckFailedException.class);

        // 3. Single-byte mid-file tamper attack
        byte[] tampered = Arrays.copyOf(ciphertextFile, ciphertextFile.length);
        tampered[tampered.length / 2] ^= 0x01;
        assertThatThrownBy(() -> drainDecryptedStream(aad, tampered))
                .isInstanceOf(IntegrityCheckFailedException.class);

        // 4. Chunk swap / reordering attack (swap two ciphertext chunks after headers)
        byte[] reordered = Arrays.copyOf(ciphertextFile, ciphertextFile.length);
        int offset1 = 512;
        int offset2 = offset1 + chunkSize;
        byte[] slice1 = Arrays.copyOfRange(reordered, offset1, offset1 + chunkSize);
        byte[] slice2 = Arrays.copyOfRange(reordered, offset2, offset2 + chunkSize);
        System.arraycopy(slice2, 0, reordered, offset1, chunkSize);
        System.arraycopy(slice1, 0, reordered, offset2, chunkSize);
        assertThatThrownBy(() -> drainDecryptedStream(aad, reordered))
                .isInstanceOf(IntegrityCheckFailedException.class);

        // 5. Wrong AAD attack
        assertThatThrownBy(() -> drainDecryptedStream(AadContext.of("fileId", "other.pdf"), ciphertextFile))
                .isInstanceOf(IntegrityCheckFailedException.class);

        assertThat(auditEvents).anyMatch(e -> e.category() == AuditCategory.DATA_ACCESS && e.operation().equals("envelope.sealStream"));
        assertThat(auditEvents).anyMatch(e -> e.category() == AuditCategory.DATA_ACCESS && e.operation().equals("envelope.openStream"));
    }

    private byte[] drainDecryptedStream(AadContext aad, byte[] ciphertext) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (InputStream in = envelopeService.wrapDecryptingStream(
                new OpenStreamCommand(aad),
                new ByteArrayInputStream(ciphertext)
        )) {
            in.transferTo(out);
        }
        return out.toByteArray();
    }
}
