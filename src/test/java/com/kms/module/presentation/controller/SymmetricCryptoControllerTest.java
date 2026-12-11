package com.kms.module.presentation.controller;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.kms.module.application.assembler.KeyLifecycleResultAssembler;
import com.kms.module.application.assembler.SymmetricCryptoResultAssembler;
import com.kms.module.application.service.crypto.SymmetricCryptoCommandService;
import com.kms.module.application.service.key.KeyLifecycleCommandService;
import com.kms.module.application.shared.command.key.CreateKeyMaterialCommand;
import com.kms.module.application.shared.command.key.RotateKeyCommand;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.infrastructure.adapter.CaffeineCacheCleanerAdapter;
import com.kms.module.infrastructure.adapter.InMemoryKeyLifecycleProviderAdapter;
import com.kms.module.infrastructure.adapter.InMemorySymmetricCryptoProviderAdapter;
import com.kms.module.infrastructure.adapter.NoopKeyCatalogRepositoryAdapter;
import com.kms.module.infrastructure.adapter.SystemClockProviderAdapter;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import com.kms.module.presentation.advice.KmsExceptionHandler;
import com.kms.module.presentation.assembler.BarrierResourceAssembler;
import com.kms.module.presentation.assembler.SymmetricCryptoResourceAssembler;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * {@link SymmetricCryptoController} 與 {@link KmsExceptionHandler} REST API 整合測試（MockMvc）。
 */
class SymmetricCryptoControllerTest {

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
        this.keyLifecycleService = new KeyLifecycleCommandService(
                new InMemoryKeyLifecycleProviderAdapter(keyStore),
                new NoopKeyCatalogRepositoryAdapter(),
                new CaffeineCacheCleanerAdapter(new ZeroizingCaffeineCache(64, Duration.ofMinutes(5))),
                event -> {
                },
                new SystemClockProviderAdapter(),
                new KeyLifecycleResultAssembler(),
                false
        );

        SymmetricCryptoCommandService cryptoService = new SymmetricCryptoCommandService(
                new InMemorySymmetricCryptoProviderAdapter(keyStore),
                event -> {
                },
                new SystemClockProviderAdapter(),
                new SymmetricCryptoResultAssembler(),
                false
        );

        SymmetricCryptoController controller = new SymmetricCryptoController(
                cryptoService,
                cryptoService,
                cryptoService,
                new SymmetricCryptoResourceAssembler()
        );
        KmsExceptionHandler exceptionHandler = new KmsExceptionHandler(new BarrierResourceAssembler());

        this.mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(exceptionHandler)
                .build();
    }

    /**
     * Feature: 對稱加解密與 Rewrap REST API 完整流程
     * Scenario: 透過 HTTP API 完成加密、解密、金鑰輪換後 Rewrap 升級與錯誤 AAD 拒絕 (400)
     *   Given 一把已建立之對稱金鑰 keys/api-token-kek
     *   When 依序呼叫 POST /encrypt、POST /decrypt、輪換至 v2 後呼叫 POST /rewrap，並測試錯誤 AAD 解密
     *   Then /encrypt 回傳 kms:v1: 密文，/decrypt 完整還原原始 Base64 明文
     *   And /rewrap 升版至 newKeyVersion=2 且 plaintextExposed=false
     *   And 錯誤 AAD 解密回傳 400 Bad Request 與 errorCode=INTEGRITY_CHECK_FAILED
     */
    @Test
    void shouldExecuteEncryptDecryptRewrapAndRejectBadAadViaRestApi() throws Exception {
        KeyRef keyRef = KeyRef.parse("keys/api-token-kek");
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                keyRef,
                new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                false
        ));

        String plaintextB64 = Base64.getEncoder().encodeToString("Hello KMS 03".getBytes(StandardCharsets.UTF_8));
        MvcResult encMvc = mockMvc.perform(post("/api/v1/kms/crypto/encrypt")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "keyRef": "keys/api-token-kek",
                                  "plaintextBase64": "%s",
                                  "aad": { "tenant": "t01", "userId": "u99" }
                                }
                                """.formatted(plaintextB64)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keyRef").value("keys/api-token-kek"))
                .andExpect(jsonPath("$.keyVersion").value(1))
                .andExpect(jsonPath("$.encodedCiphertext").isString())
                .andReturn();

        JsonNode encJson = jsonMapper.readTree(encMvc.getResponse().getContentAsString());
        String encodedCiphertext = encJson.get("encodedCiphertext").asString();

        mockMvc.perform(post("/api/v1/kms/crypto/decrypt")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "encodedCiphertext": "%s",
                                  "aad": { "userId": "u99", "tenant": "t01" }
                                }
                                """.formatted(encodedCiphertext)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.plaintextBase64").value(plaintextB64))
                .andExpect(jsonPath("$.keyVersion").value(1));

        keyLifecycleService.rotateKey(new RotateKeyCommand(keyRef));

        MvcResult rewrapMvc = mockMvc.perform(post("/api/v1/kms/crypto/rewrap")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "encodedCiphertext": "%s",
                                  "aad": { "tenant": "t01", "userId": "u99" }
                                }
                                """.formatted(encodedCiphertext)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.previousKeyVersion").value(1))
                .andExpect(jsonPath("$.newKeyVersion").value(2))
                .andExpect(jsonPath("$.plaintextExposed").value(false))
                .andReturn();

        String upgradedCiphertext = jsonMapper.readTree(rewrapMvc.getResponse().getContentAsString())
                .get("encodedCiphertext").asString();

        mockMvc.perform(post("/api/v1/kms/crypto/decrypt")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "encodedCiphertext": "%s",
                                  "aad": { "tenant": "t01", "userId": "u99" }
                                }
                                """.formatted(upgradedCiphertext)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.plaintextBase64").value(plaintextB64))
                .andExpect(jsonPath("$.keyVersion").value(2));

        mockMvc.perform(post("/api/v1/kms/crypto/decrypt")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "encodedCiphertext": "%s",
                                  "aad": { "tenant": "t01", "userId": "wrong-user" }
                                }
                                """.formatted(upgradedCiphertext)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("INTEGRITY_CHECK_FAILED"));
    }
}
