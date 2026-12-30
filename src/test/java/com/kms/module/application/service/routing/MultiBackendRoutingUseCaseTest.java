package com.kms.module.application.service.routing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.kms.module.application.assembler.EnvelopeCryptoResultAssembler;
import com.kms.module.application.assembler.RoutingResultAssembler;
import com.kms.module.application.assembler.SymmetricCryptoResultAssembler;
import com.kms.module.application.service.crypto.SymmetricCryptoCommandService;
import com.kms.module.application.service.envelope.EnvelopeCryptoCommandService;
import com.kms.module.application.shared.command.audit.RecordAuditEventCommand;
import com.kms.module.application.shared.command.crypto.DecryptDataCommand;
import com.kms.module.application.shared.command.crypto.EncryptDataCommand;
import com.kms.module.application.shared.command.envelope.OpenDataCommand;
import com.kms.module.application.shared.command.envelope.SealDataCommand;
import com.kms.module.application.shared.command.routing.MigrateCiphertextBackendCommand;
import com.kms.module.application.shared.command.routing.SwitchPrimaryBackendCommand;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.dto.crypto.DataDecryptedResult;
import com.kms.module.application.shared.dto.crypto.DataEncryptedResult;
import com.kms.module.application.shared.dto.envelope.DataOpenedResult;
import com.kms.module.application.shared.dto.envelope.DataSealedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.dto.provider.DataKeyGeneratedProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricEncryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricRewrapProviderResult;
import com.kms.module.application.shared.dto.routing.CiphertextMigratedResult;
import com.kms.module.application.shared.dto.routing.PrimaryBackendSwitchedResult;
import com.kms.module.application.shared.exception.BarrierSealedException;
import com.kms.module.application.shared.exception.IntegrityCheckFailedException;
import com.kms.module.application.shared.exception.KmsEngineUnavailableException;
import com.kms.module.application.shared.exception.ProviderNotFoundException;
import com.kms.module.application.shared.query.routing.ListCryptoBackendsQuery;
import com.kms.module.application.shared.security.AadContext;
import com.kms.module.application.shared.security.DekCachePolicy;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.application.shared.security.ResiliencePolicy;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.application.shared.view.routing.CryptoBackendSearchedView;
import com.kms.module.application.port.out.crypto.SymmetricCryptoProviderPort;
import com.kms.module.application.port.out.envelope.DataKeyGeneratorPort;
import com.kms.module.infrastructure.adapter.cache.CaffeineCacheCleanerAdapter;
import com.kms.module.infrastructure.adapter.envelope.CaffeineDekCacheProviderAdapter;
import com.kms.module.infrastructure.adapter.envelope.InMemoryDataKeyGeneratorAdapter;
import com.kms.module.infrastructure.adapter.crypto.InMemorySymmetricCryptoProviderAdapter;
import com.kms.module.infrastructure.adapter.envelope.JcaTinkLocalAeadEncryptorAdapter;
import com.kms.module.infrastructure.adapter.routing.MultiBackendCryptoRouterAdapter;
import com.kms.module.infrastructure.adapter.routing.ResilientCallExecutorAdapter;
import com.kms.module.infrastructure.adapter.clock.SystemClockProviderAdapter;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.infrastructure.crypto.JcaAndTinkLocalAeadEngine;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import com.kms.module.infrastructure.routing.CryptoBackendRegistration;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * 模組 07（多保護等級路由、雙讀單寫、跨後端密文遷移與容錯重試）完整 BDD 業務情境測試。
 */
class MultiBackendRoutingUseCaseTest {

    private InMemoryKeyStore legacySoftwareStore;
    private InMemoryKeyStore targetHsmStore;
    private ZeroizingCaffeineCache cache;
    private List<RecordAuditEventCommand> auditEvents;
    private MultiBackendCryptoRouterAdapter router;
    private RoutingQueryService routingQueryService;
    private RoutingCommandService routingCommandService;
    private SymmetricCryptoCommandService symmetricService;
    private EnvelopeCryptoCommandService envelopeService;

    @BeforeEach
    void setUp() {
        this.legacySoftwareStore = createUnsealedStore();
        this.targetHsmStore = createUnsealedStore();
        this.cache = new ZeroizingCaffeineCache(64, Duration.ofMinutes(5));
        this.auditEvents = new ArrayList<>();
        SystemClockProviderAdapter clock = new SystemClockProviderAdapter();

        KeyRef kek = KeyRef.parse("keys/orders-payment-kek");
        KeySpec aesSpec = new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE);
        legacySoftwareStore.createKey(kek, aesSpec, false);
        targetHsmStore.createKey(kek, new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.HSM), false);

        CryptoBackendRegistration legacyReg = new CryptoBackendRegistration(
                "in-memory",
                "Legacy Software Engine",
                ProtectionLevel.SOFTWARE,
                List.of(KeyAlgorithm.AES_256_GCM, KeyAlgorithm.CHACHA20_POLY1305),
                new InMemorySymmetricCryptoProviderAdapter(legacySoftwareStore),
                new InMemoryDataKeyGeneratorAdapter(legacySoftwareStore),
                () -> true
        );
        CryptoBackendRegistration hsmReg = new CryptoBackendRegistration(
                "pkcs11-hsm",
                "Hardware Security Module (Mock PKCS#11)",
                ProtectionLevel.HSM,
                List.of(KeyAlgorithm.AES_256_GCM),
                new AliasedSymmetricProvider("pkcs11-hsm", new InMemorySymmetricCryptoProviderAdapter(targetHsmStore)),
                new AliasedDataKeyProvider("pkcs11-hsm", new InMemoryDataKeyGeneratorAdapter(targetHsmStore)),
                () -> true
        );

        this.router = new MultiBackendCryptoRouterAdapter(List.of(legacyReg, hsmReg), "in-memory");
        JcaTinkLocalAeadEncryptorAdapter localAead = new JcaTinkLocalAeadEncryptorAdapter(new JcaAndTinkLocalAeadEngine());

        this.routingQueryService = new RoutingQueryService(router, new RoutingResultAssembler());
        this.routingCommandService = new RoutingCommandService(
                router,
                localAead,
                new CaffeineCacheCleanerAdapter(cache),
                auditEvents::add,
                clock,
                new RoutingResultAssembler()
        );
        this.symmetricService = new SymmetricCryptoCommandService(
                router,
                auditEvents::add,
                clock,
                new SymmetricCryptoResultAssembler()
        );
        DekCachePolicy dekPolicy = DekCachePolicy.defaultPolicy();
        this.envelopeService = new EnvelopeCryptoCommandService(
                router,
                new CaffeineDekCacheProviderAdapter(cache, dekPolicy, clock),
                localAead,
                auditEvents::add,
                clock,
                new EnvelopeCryptoResultAssembler(),
                dekPolicy
        );
    }

    private InMemoryKeyStore createUnsealedStore() {
        InMemoryBarrierStore barrier = new InMemoryBarrierStore();
        BarrierProviderInitializedResult init = barrier.initialize(1, 1);
        barrier.unseal(init.unsealShares().get(0));
        return new InMemoryKeyStore(barrier);
    }

    /**
     * Feature: 多後端引擎註冊盤點、保護等級過濾與雙讀單寫零停機切換
     * Scenario: 初始以 SOFTWARE 引擎加密後切換主力至 HSM 引擎，驗證舊密文仍可透明解密且新密文寫入 HSM
     *   Given 系統同時註冊了 in-memory (SOFTWARE) 與 pkcs11-hsm (HSM) 兩座後端且初始主力為 in-memory
     *   When 查詢全部後端並以 ProtectionLevel.HSM 過濾
     *   Then 應分別回傳 2 座與 1 座引擎且健康狀態皆為 true
     *   When 以 in-memory 加密一筆對稱密文與一筆信封密文，接著呼叫 switchPrimaryBackend 切換主力至 pkcs11-hsm
     *   Then 本地 DEK 快取應立即清零，且後續新加密寫入 pkcs11-hsm
     *   And 舊 in-memory 密文依然可經由 decrypt 與 open 透明還原原始明文（雙讀單寫）
     */
    @Test
    void shouldSupportDualReadSingleWriteAcrossBackendSwitch() {
        CryptoBackendSearchedView allView = routingQueryService.listBackends(new ListCryptoBackendsQuery(null));
        assertThat(allView.primaryProviderId()).isEqualTo("in-memory");
        assertThat(allView.totalCount()).isEqualTo(2);

        CryptoBackendSearchedView hsmOnly = routingQueryService.listBackends(
                new ListCryptoBackendsQuery(ProtectionLevel.HSM)
        );
        assertThat(hsmOnly.totalCount()).isEqualTo(1);
        assertThat(hsmOnly.backends().get(0).providerId()).isEqualTo("pkcs11-hsm");
        assertThat(hsmOnly.backends().get(0).healthy()).isTrue();

        KeyRef kek = KeyRef.parse("keys/orders-payment-kek");
        AadContext aad = AadContext.of(Map.of("tenant", "t-01", "orderId", "ORD-001"));

        DataEncryptedResult legacySym;
        try (SecretBytes pt = SecretBytes.fromUtf8("legacy-symmetric-secret")) {
            legacySym = symmetricService.encrypt(new EncryptDataCommand(kek, pt, aad));
        }
        assertThat(legacySym.providerId()).isEqualTo("in-memory");

        DataSealedResult legacyEnv;
        try (SecretBytes pt = SecretBytes.fromUtf8("legacy-envelope-secret")) {
            legacyEnv = envelopeService.seal(new SealDataCommand(kek, pt, aad));
        }
        assertThat(legacyEnv.providerId()).isEqualTo("in-memory");

        SecretBytes cachedProbe = SecretBytes.fromUtf8("probe-dek");
        cache.put("dek:v1:probe", cachedProbe::zeroize);

        PrimaryBackendSwitchedResult switched = routingCommandService.switchPrimaryBackend(
                new SwitchPrimaryBackendCommand("pkcs11-hsm")
        );
        assertThat(switched.previousProviderId()).isEqualTo("in-memory");
        assertThat(switched.currentProviderId()).isEqualTo("pkcs11-hsm");
        assertThat(switched.cachesCleared()).isTrue();
        assertThat(cachedProbe.isZeroized()).isTrue();

        // New writes now route to pkcs11-hsm
        DataEncryptedResult newSym;
        try (SecretBytes pt = SecretBytes.fromUtf8("hsm-symmetric-secret")) {
            newSym = symmetricService.encrypt(new EncryptDataCommand(kek, pt, aad));
        }
        assertThat(newSym.providerId()).isEqualTo("pkcs11-hsm");

        // Legacy in-memory ciphertexts STILL decrypt transparently (Dual-Read)
        DataDecryptedResult decLegacySym = symmetricService.decrypt(
                new DecryptDataCommand(legacySym.encodedCiphertext(), aad)
        );
        try (SecretBytes recovered = decLegacySym.plaintext()) {
            String text = recovered.expose(bytes -> new String(bytes, StandardCharsets.UTF_8));
            assertThat(text).isEqualTo("legacy-symmetric-secret");
            assertThat(decLegacySym.providerId()).isEqualTo("in-memory");
        }

        DataOpenedResult openedLegacyEnv = envelopeService.open(
                new OpenDataCommand(legacyEnv.encodedCiphertext(), aad)
        );
        try (SecretBytes recovered = openedLegacyEnv.plaintext()) {
            String text = recovered.expose(bytes -> new String(bytes, StandardCharsets.UTF_8));
            assertThat(text).isEqualTo("legacy-envelope-secret");
            assertThat(openedLegacyEnv.providerId()).isEqualTo("in-memory");
        }
    }

    /**
     * Feature: 跨後端密文零停機遷移 (MigrateCiphertextBackendUseCase)
     * Scenario: 將 in-memory 產出之對稱與信封密文遷移至 pkcs11-hsm 後端，並驗證 AAD 防護與未知後端阻擋
     *   Given 以 in-memory 加密之對稱直接密文與單筆信封密文（皆綁定 AAD）
     *   When 呼叫 migrateCiphertext 將兩筆密文遷移至 pkcs11-hsm
     *   Then 兩筆密文分別以 SYMMETRIC 與 ENVELOPE 模式成功遷移至 pkcs11-hsm 且可還原完全一致之明文
     *   And 若遷移時傳入錯誤 AAD 應拋出 IntegrityCheckFailedException
     *   And 若指定不存在之目標後端應拋出 ProviderNotFoundException
     */
    @Test
    void shouldMigrateBothSymmetricAndEnvelopeCiphertextsAcrossBackends() {
        KeyRef kek = KeyRef.parse("keys/orders-payment-kek");
        AadContext aad = AadContext.of(Map.of("tenant", "t-01"));

        DataEncryptedResult symOld;
        try (SecretBytes pt = SecretBytes.fromUtf8("migrate-me-symmetric")) {
            symOld = symmetricService.encrypt(new EncryptDataCommand(kek, pt, aad));
        }
        DataSealedResult envOld;
        try (SecretBytes pt = SecretBytes.fromUtf8("migrate-me-envelope")) {
            envOld = envelopeService.seal(new SealDataCommand(kek, pt, aad));
        }

        CiphertextMigratedResult symMigrated = routingCommandService.migrateCiphertext(
                new MigrateCiphertextBackendCommand(symOld.encodedCiphertext(), "pkcs11-hsm", null, aad)
        );
        assertThat(symMigrated.ciphertextMode()).isEqualTo("SYMMETRIC");
        assertThat(symMigrated.sourceProviderId()).isEqualTo("in-memory");
        assertThat(symMigrated.targetProviderId()).isEqualTo("pkcs11-hsm");
        assertThat(symMigrated.plaintextExposed()).isTrue();

        DataDecryptedResult decNewSym = symmetricService.decrypt(
                new DecryptDataCommand(symMigrated.encodedCiphertext(), aad)
        );
        try (SecretBytes recovered = decNewSym.plaintext()) {
            String text = recovered.expose(bytes -> new String(bytes, StandardCharsets.UTF_8));
            assertThat(text).isEqualTo("migrate-me-symmetric");
            assertThat(decNewSym.providerId()).isEqualTo("pkcs11-hsm");
        }

        CiphertextMigratedResult envMigrated = routingCommandService.migrateCiphertext(
                new MigrateCiphertextBackendCommand(envOld.encodedCiphertext(), "pkcs11-hsm", null, aad)
        );
        assertThat(envMigrated.ciphertextMode()).isEqualTo("ENVELOPE");
        assertThat(envMigrated.sourceProviderId()).isEqualTo("in-memory");
        assertThat(envMigrated.targetProviderId()).isEqualTo("pkcs11-hsm");

        DataOpenedResult openedNewEnv = envelopeService.open(
                new OpenDataCommand(envMigrated.encodedCiphertext(), aad)
        );
        try (SecretBytes recovered = openedNewEnv.plaintext()) {
            String text = recovered.expose(bytes -> new String(bytes, StandardCharsets.UTF_8));
            assertThat(text).isEqualTo("migrate-me-envelope");
            assertThat(openedNewEnv.providerId()).isEqualTo("pkcs11-hsm");
        }

        assertThatThrownBy(() -> routingCommandService.migrateCiphertext(
                new MigrateCiphertextBackendCommand(
                        symOld.encodedCiphertext(),
                        "pkcs11-hsm",
                        null,
                        AadContext.of(Map.of("tenant", "tampered"))
                )
        )).isInstanceOf(IntegrityCheckFailedException.class);

        assertThatThrownBy(() -> routingCommandService.switchPrimaryBackend(
                new SwitchPrimaryBackendCommand("unknown-cloud-kms")
        )).isInstanceOf(ProviderNotFoundException.class);

        assertThat(auditEvents).anyMatch(e -> "routing.migrateCiphertext".equals(e.operation())
                && e.outcome() == AuditOutcome.SUCCESS);
    }

    /**
     * Feature: 遠端引擎容錯退避重試與逾時護欄 (ResilientCallExecutorAdapter)
     * Scenario: 暫時性 503 (ENGINE_UNAVAILABLE) 連敗兩次後重試成功；確定性錯誤 0 重試立即拋出；逾時中斷拋出 ENGINE_UNAVAILABLE
     *   Given 一個 maxAttempts=3、initialBackoffMs=10、timeoutMs=150 的 ResilientCallExecutorAdapter
     *   When 遠端呼叫前兩次拋出 KmsEngineUnavailableException、第三次成功回傳 "recovered"
     *   Then 應共嘗試 3 次並最終成功回傳 "recovered"
     *   When 遠端呼叫拋出 IntegrityCheckFailedException 或 BarrierSealedException
     *   Then 應維持 0 重試（僅執行 1 次）立即拋出原例外
     *   When 遠端呼叫阻塞超過 timeoutMs
     *   Then 應於逾時後中止並拋出 KmsEngineUnavailableException
     */
    @Test
    void shouldRetryTransientFailuresSkipDeterministicErrorsAndEnforceTimeout() {
        ResiliencePolicy policy = new ResiliencePolicy(true, 3, 10L, 40L, 0.2d, 150L);
        try (ResilientCallExecutorAdapter executor = new ResilientCallExecutorAdapter(policy)) {
            AtomicInteger transientAttempts = new AtomicInteger(0);
            String recovered = executor.execute("test.transient", () -> {
                int current = transientAttempts.incrementAndGet();
                if (current <= 2) {
                    throw new KmsEngineUnavailableException("Simulated OpenBao 503 #" + current, null);
                }
                return "recovered";
            });
            assertThat(recovered).isEqualTo("recovered");
            assertThat(transientAttempts.get()).isEqualTo(3);

            AtomicInteger deterministicAttempts = new AtomicInteger(0);
            assertThatThrownBy(() -> executor.execute("test.integrity", () -> {
                deterministicAttempts.incrementAndGet();
                throw new IntegrityCheckFailedException("Bad GCM tag");
            })).isInstanceOf(IntegrityCheckFailedException.class);
            assertThat(deterministicAttempts.get()).isEqualTo(1);

            AtomicInteger sealedAttempts = new AtomicInteger(0);
            assertThatThrownBy(() -> executor.execute("test.sealed", () -> {
                sealedAttempts.incrementAndGet();
                throw new BarrierSealedException("OpenBao barrier is sealed");
            })).isInstanceOf(BarrierSealedException.class);
            assertThat(sealedAttempts.get()).isEqualTo(1);

            ResiliencePolicy singleTimeoutPolicy = new ResiliencePolicy(true, 1, 0L, 0L, 0.0d, 60L);
            try (ResilientCallExecutorAdapter timeoutExecutor = new ResilientCallExecutorAdapter(singleTimeoutPolicy)) {
                assertThatThrownBy(() -> timeoutExecutor.execute("test.timeout", () -> {
                    try {
                        Thread.sleep(500L);
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                    }
                    return "never";
                })).isInstanceOf(KmsEngineUnavailableException.class)
                        .hasMessageContaining("timed out");
            }
        }
    }

    private static final class AliasedSymmetricProvider implements SymmetricCryptoProviderPort {

        private final String aliasProviderId;
        private final SymmetricCryptoProviderPort delegate;

        private AliasedSymmetricProvider(String aliasProviderId, SymmetricCryptoProviderPort delegate) {
            this.aliasProviderId = aliasProviderId;
            this.delegate = delegate;
        }

        @Override
        public String providerId() {
            return aliasProviderId;
        }

        @Override
        public SymmetricEncryptProviderResult encrypt(KeyRef keyRef, SecretBytes plaintext, byte[] associatedData) {
            SymmetricEncryptProviderResult r = delegate.encrypt(keyRef, plaintext, associatedData);
            return new SymmetricEncryptProviderResult(r.rawCiphertext(), r.keyVersion(), aliasProviderId);
        }

        @Override
        public SymmetricDecryptProviderResult decrypt(KeyRef keyRef, int keyVersion, byte[] rawCiphertext, byte[] associatedData) {
            SymmetricDecryptProviderResult r = delegate.decrypt(keyRef, keyVersion, rawCiphertext, associatedData);
            return new SymmetricDecryptProviderResult(r.plaintext(), r.keyVersion(), aliasProviderId);
        }

        @Override
        public SymmetricRewrapProviderResult rewrap(KeyRef keyRef, int sourceKeyVersion, byte[] rawCiphertext, byte[] associatedData) {
            SymmetricRewrapProviderResult r = delegate.rewrap(keyRef, sourceKeyVersion, rawCiphertext, associatedData);
            return new SymmetricRewrapProviderResult(r.rawCiphertext(), r.newKeyVersion(), aliasProviderId);
        }
    }

    private static final class AliasedDataKeyProvider implements DataKeyGeneratorPort {

        private final String aliasProviderId;
        private final DataKeyGeneratorPort delegate;

        private AliasedDataKeyProvider(String aliasProviderId, DataKeyGeneratorPort delegate) {
            this.aliasProviderId = aliasProviderId;
            this.delegate = delegate;
        }

        @Override
        public String providerId() {
            return aliasProviderId;
        }

        @Override
        public DataKeyGeneratedProviderResult generateDataKey(KeyRef keyRef) {
            DataKeyGeneratedProviderResult r = delegate.generateDataKey(keyRef);
            return new DataKeyGeneratedProviderResult(r.plaintextDek(), r.encryptedDek(), r.keyVersion(), aliasProviderId);
        }

        @Override
        public SecretBytes decryptDataKey(KeyRef keyRef, int keyVersion, byte[] encryptedDek) {
            return delegate.decryptDataKey(keyRef, keyVersion, encryptedDek);
        }
    }
}
