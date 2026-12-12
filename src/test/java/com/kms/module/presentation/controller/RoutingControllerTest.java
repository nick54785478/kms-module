package com.kms.module.presentation.controller;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.kms.module.application.assembler.RoutingResultAssembler;
import com.kms.module.application.assembler.SymmetricCryptoResultAssembler;
import com.kms.module.application.port.out.crypto.SymmetricCryptoProviderPort;
import com.kms.module.application.service.crypto.SymmetricCryptoCommandService;
import com.kms.module.application.service.routing.RoutingCommandService;
import com.kms.module.application.service.routing.RoutingQueryService;
import com.kms.module.application.shared.command.crypto.EncryptDataCommand;
import com.kms.module.application.shared.dto.crypto.DataEncryptedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.dto.provider.SymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricEncryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricRewrapProviderResult;
import com.kms.module.application.shared.security.AadContext;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.adapter.CaffeineCacheCleanerAdapter;
import com.kms.module.infrastructure.adapter.InMemoryDataKeyGeneratorAdapter;
import com.kms.module.infrastructure.adapter.InMemorySymmetricCryptoProviderAdapter;
import com.kms.module.infrastructure.adapter.JcaTinkLocalAeadEncryptorAdapter;
import com.kms.module.infrastructure.adapter.MultiBackendCryptoRouterAdapter;
import com.kms.module.infrastructure.adapter.SystemClockProviderAdapter;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.infrastructure.crypto.JcaAndTinkLocalAeadEngine;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import com.kms.module.infrastructure.routing.CryptoBackendRegistration;
import com.kms.module.presentation.advice.KmsExceptionHandler;
import com.kms.module.presentation.assembler.BarrierResourceAssembler;
import com.kms.module.presentation.assembler.RoutingResourceAssembler;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/**
 * {@link RoutingController} 與 {@link KmsExceptionHandler} REST API 整合測試（MockMvc）。
 */
class RoutingControllerTest {

    private SymmetricCryptoCommandService symmetricService;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        InMemoryKeyStore storeA = createUnsealedStore();
        InMemoryKeyStore storeB = createUnsealedStore();
        KeyRef kek = KeyRef.parse("keys/orders-payment-kek");
        storeA.createKey(kek, new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE), false);
        storeB.createKey(kek, new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.HSM), false);

        CryptoBackendRegistration regA = new CryptoBackendRegistration(
                "in-memory",
                "In-Memory Software Engine",
                ProtectionLevel.SOFTWARE,
                List.of(KeyAlgorithm.AES_256_GCM),
                new InMemorySymmetricCryptoProviderAdapter(storeA),
                new InMemoryDataKeyGeneratorAdapter(storeA),
                () -> true
        );
        CryptoBackendRegistration regB = new CryptoBackendRegistration(
                "pkcs11-hsm",
                "HSM Backend",
                ProtectionLevel.HSM,
                List.of(KeyAlgorithm.AES_256_GCM),
                new PrefixSymmetricAdapter("pkcs11-hsm", new InMemorySymmetricCryptoProviderAdapter(storeB)),
                new InMemoryDataKeyGeneratorAdapter(storeB),
                () -> true
        );

        MultiBackendCryptoRouterAdapter router = new MultiBackendCryptoRouterAdapter(List.of(regA, regB), "in-memory");
        SystemClockProviderAdapter clock = new SystemClockProviderAdapter();
        ZeroizingCaffeineCache cache = new ZeroizingCaffeineCache(64, Duration.ofMinutes(5));

        this.symmetricService = new SymmetricCryptoCommandService(
                router,
                event -> {
                },
                clock,
                new SymmetricCryptoResultAssembler(),
                false
        );

        RoutingQueryService queryService = new RoutingQueryService(router, new RoutingResultAssembler());
        RoutingCommandService commandService = new RoutingCommandService(
                router,
                new JcaTinkLocalAeadEncryptorAdapter(new JcaAndTinkLocalAeadEngine()),
                new CaffeineCacheCleanerAdapter(cache),
                event -> {
                },
                clock,
                new RoutingResultAssembler(),
                false
        );
        RoutingController controller = new RoutingController(
                queryService,
                commandService,
                commandService,
                new RoutingResourceAssembler()
        );
        this.mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new KmsExceptionHandler(new BarrierResourceAssembler()))
                .build();
    }

    private InMemoryKeyStore createUnsealedStore() {
        InMemoryBarrierStore barrier = new InMemoryBarrierStore();
        BarrierProviderInitializedResult init = barrier.initialize(1, 1);
        barrier.unseal(init.unsealShares().get(0));
        return new InMemoryKeyStore(barrier);
    }

    /**
     * Feature: 多後端路由與遷移 REST API 完整流程
     * Scenario: 透過 HTTP API 查詢多後端清單、切換主力引擎、遷移既有密文並驗證未知引擎回傳 404
     *   Given 同時註冊了 in-memory 與 pkcs11-hsm 兩座後端，且已由 in-memory 產出一筆密文
     *   When 依序呼叫 GET /routing/backends、PUT /routing/primary 與 POST /routing/migrate
     *   Then 三支端點皆回傳 200 OK 與預期之 JSON 欄位
     *   And 當切換或遷移至未註冊引擎時回傳 404 Not Found 與 PROVIDER_NOT_FOUND
     */
    @Test
    void shouldListSwitchAndMigrateBackendsViaRestApi() throws Exception {
        KeyRef kek = KeyRef.parse("keys/orders-payment-kek");
        AadContext aad = AadContext.of(Map.of("tenant", "t-01"));
        DataEncryptedResult oldCipher;
        try (SecretBytes pt = SecretBytes.fromUtf8("rest-migrate-secret")) {
            oldCipher = symmetricService.encrypt(new EncryptDataCommand(kek, pt, aad));
        }

        mockMvc.perform(get("/api/v1/kms/routing/backends"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.primaryProviderId").value("in-memory"))
                .andExpect(jsonPath("$.totalCount").value(2));

        mockMvc.perform(get("/api/v1/kms/routing/backends").param("protectionLevel", "HSM"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalCount").value(1))
                .andExpect(jsonPath("$.backends[0].providerId").value("pkcs11-hsm"));

        mockMvc.perform(put("/api/v1/kms/routing/primary")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "targetProviderId": "pkcs11-hsm"
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.previousProviderId").value("in-memory"))
                .andExpect(jsonPath("$.currentProviderId").value("pkcs11-hsm"))
                .andExpect(jsonPath("$.cachesCleared").value(true));

        mockMvc.perform(post("/api/v1/kms/routing/migrate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "encodedCiphertext": "%s",
                                  "aad": { "tenant": "t-01" }
                                }
                                """.formatted(oldCipher.encodedCiphertext())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ciphertextMode").value("SYMMETRIC"))
                .andExpect(jsonPath("$.sourceProviderId").value("in-memory"))
                .andExpect(jsonPath("$.targetProviderId").value("pkcs11-hsm"))
                .andExpect(jsonPath("$.plaintextExposed").value(true));

        mockMvc.perform(put("/api/v1/kms/routing/primary")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "targetProviderId": "non-existent-provider"
                                }
                                """))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.errorCode").value("PROVIDER_NOT_FOUND"));
    }

    private static final class PrefixSymmetricAdapter implements SymmetricCryptoProviderPort {

        private final String providerId;
        private final SymmetricCryptoProviderPort delegate;

        private PrefixSymmetricAdapter(String providerId, SymmetricCryptoProviderPort delegate) {
            this.providerId = providerId;
            this.delegate = delegate;
        }

        @Override
        public String providerId() {
            return providerId;
        }

        @Override
        public SymmetricEncryptProviderResult encrypt(KeyRef keyRef, SecretBytes plaintext, byte[] associatedData) {
            SymmetricEncryptProviderResult r = delegate.encrypt(keyRef, plaintext, associatedData);
            return new SymmetricEncryptProviderResult(r.rawCiphertext(), r.keyVersion(), providerId);
        }

        @Override
        public SymmetricDecryptProviderResult decrypt(KeyRef keyRef, int keyVersion, byte[] rawCiphertext, byte[] associatedData) {
            SymmetricDecryptProviderResult r = delegate.decrypt(keyRef, keyVersion, rawCiphertext, associatedData);
            return new SymmetricDecryptProviderResult(r.plaintext(), r.keyVersion(), providerId);
        }

        @Override
        public SymmetricRewrapProviderResult rewrap(KeyRef keyRef, int sourceKeyVersion, byte[] rawCiphertext, byte[] associatedData) {
            SymmetricRewrapProviderResult r = delegate.rewrap(keyRef, sourceKeyVersion, rawCiphertext, associatedData);
            return new SymmetricRewrapProviderResult(r.rawCiphertext(), r.newKeyVersion(), providerId);
        }
    }
}
