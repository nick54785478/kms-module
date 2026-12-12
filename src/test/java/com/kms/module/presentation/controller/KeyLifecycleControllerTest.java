package com.kms.module.presentation.controller;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.kms.module.application.assembler.KeyLifecycleResultAssembler;
import com.kms.module.application.service.key.KeyLifecycleCommandService;
import com.kms.module.application.service.key.KeyLifecycleQueryService;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.infrastructure.adapter.CaffeineCacheCleanerAdapter;
import com.kms.module.infrastructure.adapter.InMemoryKeyLifecycleProviderAdapter;
import com.kms.module.infrastructure.adapter.NoopKeyCatalogRepositoryAdapter;
import com.kms.module.infrastructure.adapter.SystemClockProviderAdapter;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import com.kms.module.presentation.advice.KmsExceptionHandler;
import com.kms.module.presentation.assembler.BarrierResourceAssembler;
import com.kms.module.presentation.assembler.KeyLifecycleResourceAssembler;
import java.time.Duration;
import java.util.Base64;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/**
 * {@link KeyLifecycleController} 與 {@link KmsExceptionHandler} REST API 整合測試（MockMvc）。
 */
class KeyLifecycleControllerTest {

    private InMemoryBarrierStore barrierStore;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        this.barrierStore = new InMemoryBarrierStore();
        InMemoryKeyStore keyStore = new InMemoryKeyStore(barrierStore);
        InMemoryKeyLifecycleProviderAdapter providerAdapter = new InMemoryKeyLifecycleProviderAdapter(keyStore);
        CaffeineCacheCleanerAdapter cacheCleanerAdapter = new CaffeineCacheCleanerAdapter(
                new ZeroizingCaffeineCache(64, Duration.ofMinutes(5))
        );
        KeyLifecycleResultAssembler resultAssembler = new KeyLifecycleResultAssembler();
        KeyLifecycleCommandService commandService = new KeyLifecycleCommandService(
                providerAdapter,
                new NoopKeyCatalogRepositoryAdapter(),
                cacheCleanerAdapter,
                event -> {
                },
                new SystemClockProviderAdapter(),
                resultAssembler,
                false
        );
        KeyLifecycleQueryService queryService = new KeyLifecycleQueryService(providerAdapter, resultAssembler);

        KeyLifecycleController controller = new KeyLifecycleController(
                commandService,
                queryService,
                queryService,
                commandService,
                commandService,
                commandService,
                commandService,
                commandService,
                commandService,
                new KeyLifecycleResourceAssembler()
        );
        KmsExceptionHandler exceptionHandler = new KmsExceptionHandler(new BarrierResourceAssembler());

        this.mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(exceptionHandler)
                .build();
    }

    private void unsealBarrier() {
        BarrierProviderInitializedResult init = barrierStore.initialize(3, 2);
        barrierStore.unseal(init.unsealShares().get(0));
        barrierStore.unseal(init.unsealShares().get(1));
    }

    /**
     * Feature: 金鑰生命週期與 BYOK REST API 完整流程
     * Scenario: 透過 HTTP API 依序完成建立、查詢、列表、輪換、更新版本門檻、開啟刪除保護、裁剪、BYOK 匯入與清除
     *   Given 已解封之金鑰保險箱
     *   When 依序呼叫全部 9 個 /api/v1/kms/keys 端點
     *   Then 各端點應回傳正確之 HTTP 狀態碼（201 / 200）與對應之 Response Resource JSON 欄位
     */
    @Test
    void shouldExecuteFullKeyLifecycleAndByokViaRestApi() throws Exception {
        unsealBarrier();

        mockMvc.perform(post("/api/v1/kms/keys")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "keyRef": "keys/payment-kek",
                                  "purpose": "ENCRYPT_DECRYPT",
                                  "algorithm": "AES_256_GCM",
                                  "protectionLevel": "SOFTWARE",
                                  "deletionAllowed": false
                                }
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.keyRef").value("keys/payment-kek"))
                .andExpect(jsonPath("$.latestVersion").value(1))
                .andExpect(jsonPath("$.deletionAllowed").value(false));

        mockMvc.perform(get("/api/v1/kms/keys/detail").param("keyRef", "keys/payment-kek"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keyRef").value("keys/payment-kek"))
                .andExpect(jsonPath("$.exportable").value(false))
                .andExpect(jsonPath("$.versions.length()").value(1));

        mockMvc.perform(get("/api/v1/kms/keys").param("prefix", "keys/pay"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalCount").value(1))
                .andExpect(jsonPath("$.keyRefs[0]").value("keys/payment-kek"));

        mockMvc.perform(post("/api/v1/kms/keys/rotate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"keyRef\":\"keys/payment-kek\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.latestVersion").value(2))
                .andExpect(jsonPath("$.cachesInvalidated").value(true));

        mockMvc.perform(put("/api/v1/kms/keys/version-policy")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "keyRef": "keys/payment-kek",
                                  "minDecryptionVersion": 2,
                                  "minEncryptionVersion": 2
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.minDecryptionVersion").value(2))
                .andExpect(jsonPath("$.minEncryptionVersion").value(2))
                .andExpect(jsonPath("$.cachesInvalidated").value(true));

        mockMvc.perform(put("/api/v1/kms/keys/deletion-protection")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "keyRef": "keys/payment-kek",
                                  "deletionAllowed": true
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deletionAllowed").value(true))
                .andExpect(jsonPath("$.cachesInvalidated").value(true));

        mockMvc.perform(post("/api/v1/kms/keys/trim")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"keyRef\":\"keys/payment-kek\",\"minAvailableVersion\":2}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.minAvailableVersion").value(2));

        String rawKeyB64 = Base64.getEncoder().encodeToString(new byte[32]);
        mockMvc.perform(post("/api/v1/kms/keys/import")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "keyRef": "keys/byok-partner-key",
                                  "purpose": "ENCRYPT_DECRYPT",
                                  "algorithm": "AES_256_GCM",
                                  "rawMaterialBase64": "%s",
                                  "allowRotation": true
                                }
                                """.formatted(rawKeyB64)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.keyRef").value("keys/byok-partner-key"))
                .andExpect(jsonPath("$.importedVersion").value(1));

        mockMvc.perform(post("/api/v1/kms/keys/purge")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"keyRef\":\"keys/payment-kek\",\"confirmPurge\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.purged").value(true));
    }

    /**
     * Feature: 金鑰生命週期 REST API 錯誤狀態碼映射 (KmsExceptionHandler)
     * Scenario: 針對保險箱封存(423)、用途演算法不符(400)、重複建鑰(409)與查無金鑰(404)回傳標準 HTTP 狀態碼
     *   Given 處於不同狀態的測試環境
     *   When 分別觸發封存中建鑰、錯配演算法、重複建鑰與查詢不存在金鑰
     *   Then 分別回傳 423 Locked、400 Bad Request、409 Conflict 與 404 Not Found
     */
    @Test
    void shouldMapKeyLifecycleErrorsToProperHttpStatusCodes() throws Exception {
        BarrierProviderInitializedResult init = barrierStore.initialize(3, 2);

        mockMvc.perform(post("/api/v1/kms/keys")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "keyRef": "keys/sealed-test",
                                  "purpose": "ENCRYPT_DECRYPT",
                                  "algorithm": "AES_256_GCM"
                                }
                                """))
                .andExpect(status().isLocked())
                .andExpect(jsonPath("$.errorCode").value("BARRIER_SEALED"));

        barrierStore.unseal(init.unsealShares().get(0));
        barrierStore.unseal(init.unsealShares().get(1));

        mockMvc.perform(post("/api/v1/kms/keys")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "keyRef": "keys/mismatch-key",
                                  "purpose": "ENCRYPT_DECRYPT",
                                  "algorithm": "ED25519"
                                }
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("PURPOSE_MISMATCH"));

        mockMvc.perform(get("/api/v1/kms/keys/detail").param("keyRef", "keys/does-not-exist"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.errorCode").value("KEY_NOT_FOUND"));

        String validBody = """
                {
                  "keyRef": "keys/dup-key",
                  "purpose": "ENCRYPT_DECRYPT",
                  "algorithm": "AES_256_GCM"
                }
                """;
        mockMvc.perform(post("/api/v1/kms/keys")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(validBody))
                .andExpect(status().isCreated());

        mockMvc.perform(post("/api/v1/kms/keys")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(validBody))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.errorCode").value("KEY_ALREADY_EXISTS"));
    }
}
