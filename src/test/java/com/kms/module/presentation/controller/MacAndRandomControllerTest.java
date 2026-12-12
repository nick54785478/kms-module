package com.kms.module.presentation.controller;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.kms.module.application.assembler.KeyLifecycleResultAssembler;
import com.kms.module.application.assembler.MacAndRandomResultAssembler;
import com.kms.module.application.service.key.KeyLifecycleCommandService;
import com.kms.module.application.service.mac.MacAndRandomCommandService;
import com.kms.module.application.shared.command.key.CreateKeyMaterialCommand;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.infrastructure.adapter.CaffeineCacheCleanerAdapter;
import com.kms.module.infrastructure.adapter.InMemoryKeyLifecycleProviderAdapter;
import com.kms.module.infrastructure.adapter.InMemoryMacAndRandomProviderAdapter;
import com.kms.module.infrastructure.adapter.NoopKeyCatalogRepositoryAdapter;
import com.kms.module.infrastructure.adapter.SystemClockProviderAdapter;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import com.kms.module.presentation.advice.KmsExceptionHandler;
import com.kms.module.presentation.assembler.BarrierResourceAssembler;
import com.kms.module.presentation.assembler.MacAndRandomResourceAssembler;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import tools.jackson.databind.json.JsonMapper;

/**
 * {@link MacAndRandomController} 與 {@link KmsExceptionHandler} REST API 整合測試（MockMvc）。
 */
class MacAndRandomControllerTest {

    private final JsonMapper jsonMapper = JsonMapper.builder().build();

    private KeyLifecycleCommandService keyLifecycleService;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        InMemoryBarrierStore barrierStore = new InMemoryBarrierStore();
        BarrierProviderInitializedResult init = barrierStore.initialize(3, 2);
        barrierStore.unseal(init.unsealShares().get(0));
        barrierStore.unseal(init.unsealShares().get(1));

        InMemoryKeyStore keyStore = new InMemoryKeyStore(barrierStore);
        SystemClockProviderAdapter clock = new SystemClockProviderAdapter();

        this.keyLifecycleService = new KeyLifecycleCommandService(
                new InMemoryKeyLifecycleProviderAdapter(keyStore),
                new NoopKeyCatalogRepositoryAdapter(),
                new CaffeineCacheCleanerAdapter(new ZeroizingCaffeineCache(64, Duration.ofMinutes(5))),
                event -> {
                },
                clock,
                new KeyLifecycleResultAssembler(),
                false
        );

        MacAndRandomCommandService macService = new MacAndRandomCommandService(
                new InMemoryMacAndRandomProviderAdapter(keyStore),
                event -> {
                },
                clock,
                new MacAndRandomResultAssembler(),
                false
        );

        MacAndRandomController controller = new MacAndRandomController(
                macService,
                macService,
                macService,
                new MacAndRandomResourceAssembler()
        );
        this.mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new KmsExceptionHandler(new BarrierResourceAssembler()))
                .build();
    }

    /**
     * Feature: HMAC 與安全隨機數 REST API 完整流程與長度防呆
     * Scenario: 透過 HTTP API 執行 /mac/sign、/mac/verify、/random/bytes(32) 並測試超界長度回傳 400
     *   Given 一把已建立之 HMAC_SHA256 金鑰 keys/rest-hmac
     *   When 依序呼叫 /mac/sign、/mac/verify、/random/bytes(32) 與 /random/bytes(4)
     *   Then MAC 計算與驗證通過，32-byte 隨機數回傳 200 OK，長度 4 回傳 400 INVALID_ARGUMENT
     */
    @Test
    void shouldExecuteMacSignVerifyAndRandomBytesViaRestApi() throws Exception {
        KeyRef macRef = KeyRef.parse("keys/rest-hmac");
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                macRef,
                new KeySpec(KeyPurpose.MAC, KeyAlgorithm.HMAC_SHA256, ProtectionLevel.SOFTWARE),
                false
        ));

        String dataB64 = Base64.getEncoder().encodeToString("blind-index-phone".getBytes(StandardCharsets.UTF_8));
        MvcResult signMvc = mockMvc.perform(post("/api/v1/kms/mac/sign")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "keyRef": "keys/rest-hmac",
                                  "dataBase64": "%s"
                                }
                                """.formatted(dataB64)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.algorithm").value("HMAC_SHA256"))
                .andExpect(jsonPath("$.keyVersion").value(1))
                .andReturn();

        String macB64 = jsonMapper.readTree(signMvc.getResponse().getContentAsString()).get("macBase64").asString();

        mockMvc.perform(post("/api/v1/kms/mac/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "keyRef": "keys/rest-hmac/versions/1",
                                  "dataBase64": "%s",
                                  "macBase64": "%s"
                                }
                                """.formatted(dataB64, macB64)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true));

        mockMvc.perform(post("/api/v1/kms/random/bytes")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"lengthBytes\":32,\"entropySource\":\"platform\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.lengthBytes").value(32))
                .andExpect(jsonPath("$.randomBytesBase64").isNotEmpty());

        mockMvc.perform(post("/api/v1/kms/random/bytes")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"lengthBytes\":4}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("INVALID_ARGUMENT"));
    }
}
