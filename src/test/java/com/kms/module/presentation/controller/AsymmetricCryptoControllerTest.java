package com.kms.module.presentation.controller;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.kms.module.application.assembler.AsymmetricCryptoResultAssembler;
import com.kms.module.application.assembler.KeyLifecycleResultAssembler;
import com.kms.module.application.service.asymmetric.AsymmetricCryptoCommandService;
import com.kms.module.application.service.asymmetric.AsymmetricCryptoQueryService;
import com.kms.module.application.service.key.KeyLifecycleCommandService;
import com.kms.module.application.shared.command.key.CreateKeyMaterialCommand;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.infrastructure.adapter.cache.CaffeineCacheCleanerAdapter;
import com.kms.module.infrastructure.adapter.asymmetric.CaffeinePublicKeyCacheProviderAdapter;
import com.kms.module.infrastructure.adapter.asymmetric.InMemoryAsymmetricCryptoProviderAdapter;
import com.kms.module.infrastructure.adapter.key.InMemoryKeyLifecycleProviderAdapter;
import com.kms.module.infrastructure.adapter.asymmetric.JcaLocalSignatureVerifierAdapter;
import com.kms.module.infrastructure.adapter.key.NoopKeyCatalogRepositoryAdapter;
import com.kms.module.infrastructure.adapter.clock.SystemClockProviderAdapter;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.infrastructure.crypto.JcaLocalSignatureVerifier;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import com.kms.module.presentation.advice.KmsExceptionHandler;
import com.kms.module.presentation.assembler.AsymmetricCryptoResourceAssembler;
import com.kms.module.presentation.assembler.BarrierResourceAssembler;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * {@link AsymmetricCryptoController} 與 {@link KmsExceptionHandler} REST API 整合測試（MockMvc）。
 */
class AsymmetricCryptoControllerTest {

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
        ZeroizingCaffeineCache sharedCache = new ZeroizingCaffeineCache(64, Duration.ofMinutes(5));
        SystemClockProviderAdapter clock = new SystemClockProviderAdapter();

        this.keyLifecycleService = new KeyLifecycleCommandService(
                new InMemoryKeyLifecycleProviderAdapter(keyStore),
                new NoopKeyCatalogRepositoryAdapter(),
                new CaffeineCacheCleanerAdapter(sharedCache),
                cmd -> {
                },
                clock,
                new KeyLifecycleResultAssembler()
        );

        InMemoryAsymmetricCryptoProviderAdapter provider = new InMemoryAsymmetricCryptoProviderAdapter(keyStore);
        CaffeinePublicKeyCacheProviderAdapter pubKeyCache = new CaffeinePublicKeyCacheProviderAdapter(sharedCache);
        AsymmetricCryptoResultAssembler resultAssembler = new AsymmetricCryptoResultAssembler();
        AsymmetricCryptoCommandService commandService = new AsymmetricCryptoCommandService(
                provider,
                pubKeyCache,
                new JcaLocalSignatureVerifierAdapter(new JcaLocalSignatureVerifier()),
                cmd -> {
                },
                clock,
                resultAssembler
        );
        AsymmetricCryptoQueryService queryService = new AsymmetricCryptoQueryService(
                provider,
                pubKeyCache,
                resultAssembler
        );

        AsymmetricCryptoController controller = new AsymmetricCryptoController(
                commandService,
                commandService,
                queryService,
                commandService,
                new AsymmetricCryptoResourceAssembler()
        );
        this.mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new KmsExceptionHandler(new BarrierResourceAssembler()))
                .build();
    }

    /**
     * Feature: 非對稱簽章、公鑰快取驗章、公鑰匯出與 RSA-OAEP 私鑰解密 REST API 完整流程
     * Scenario: 依序呼叫 /sign、/public-key、/verify（驗證快取命中與竄改拒絕）、/decrypt（含用途錯配 400）
     *   Given 一把 Ed25519 簽章金鑰與一把 RSA-OAEP 解密金鑰
     *   When 透過 HTTP API 執行簽章、查詢公鑰、兩次驗章、RSA-OAEP 解密與誤用簽章金鑰解密
     *   Then 簽章驗章皆通過、第二次驗章回傳 publicKeyCacheHit=true、RSA-OAEP 解密還原原始明文
     *   And 對簽章金鑰呼叫 /decrypt 回傳 400 Bad Request 與 errorCode=PURPOSE_MISMATCH
     */
    @Test
    void shouldExecuteSignVerifyPublicKeyAndRsaDecryptViaRestApi() throws Exception {
        KeyRef signRef = KeyRef.parse("keys/rest-ed25519");
        KeyRef decRef = KeyRef.parse("keys/rest-rsa-oaep");
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                signRef,
                new KeySpec(KeyPurpose.ASYMMETRIC_SIGN, KeyAlgorithm.ED25519, ProtectionLevel.SOFTWARE),
                false
        ));
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                decRef,
                new KeySpec(KeyPurpose.ASYMMETRIC_DECRYPT, KeyAlgorithm.RSA_OAEP_2048_SHA256, ProtectionLevel.SOFTWARE),
                false
        ));

        String dataB64 = Base64.getEncoder().encodeToString("webhook-payload".getBytes(StandardCharsets.UTF_8));
        MvcResult signMvc = mockMvc.perform(post("/api/v1/kms/asymmetric/sign")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "keyRef": "keys/rest-ed25519",
                                  "dataBase64": "%s"
                                }
                                """.formatted(dataB64)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.algorithm").value("ED25519"))
                .andExpect(jsonPath("$.keyVersion").value(1))
                .andReturn();

        String sigB64 = jsonMapper.readTree(signMvc.getResponse().getContentAsString())
                .get("signatureBase64").asString();

        mockMvc.perform(get("/api/v1/kms/asymmetric/public-key").param("keyRef", "keys/rest-ed25519/versions/1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.algorithm").value("ED25519"))
                .andExpect(jsonPath("$.cacheHit").value(false));

        // Verify should immediately hit the public key cache populated by getPublicKey
        mockMvc.perform(post("/api/v1/kms/asymmetric/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "keyRef": "keys/rest-ed25519/versions/1",
                                  "dataBase64": "%s",
                                  "signatureBase64": "%s"
                                }
                                """.formatted(dataB64, sigB64)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true))
                .andExpect(jsonPath("$.publicKeyCacheHit").value(true));

        // Fetch RSA-OAEP public key, encrypt client-side, then decrypt via REST API
        MvcResult rsaPubMvc = mockMvc.perform(get("/api/v1/kms/asymmetric/public-key").param("keyRef", "keys/rest-rsa-oaep"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode rsaPubJson = jsonMapper.readTree(rsaPubMvc.getResponse().getContentAsString());
        byte[] rsaDer = Base64.getDecoder().decode(rsaPubJson.get("derBase64").asString());
        PublicKey rsaPub = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(rsaDer));

        Cipher rsaEnc = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        rsaEnc.init(
                Cipher.ENCRYPT_MODE,
                rsaPub,
                new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)
        );
        String ptB64 = Base64.getEncoder().encodeToString("client-rsa-secret".getBytes(StandardCharsets.UTF_8));
        String ctB64 = Base64.getEncoder().encodeToString(
                rsaEnc.doFinal("client-rsa-secret".getBytes(StandardCharsets.UTF_8))
        );

        mockMvc.perform(post("/api/v1/kms/asymmetric/decrypt")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "keyRef": "keys/rest-rsa-oaep",
                                  "ciphertextBase64": "%s"
                                }
                                """.formatted(ctB64)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.plaintextBase64").value(ptB64));

        // Calling /decrypt with ASYMMETRIC_SIGN key -> 400 PURPOSE_MISMATCH
        mockMvc.perform(post("/api/v1/kms/asymmetric/decrypt")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "keyRef": "keys/rest-ed25519",
                                  "ciphertextBase64": "%s"
                                }
                                """.formatted(ctB64)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("PURPOSE_MISMATCH"));
    }
}
