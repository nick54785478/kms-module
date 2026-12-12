package com.kms.module.presentation.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.kms.module.application.assembler.EnvelopeCryptoResultAssembler;
import com.kms.module.application.assembler.KeyLifecycleResultAssembler;
import com.kms.module.application.service.envelope.EnvelopeCryptoCommandService;
import com.kms.module.application.service.key.KeyLifecycleCommandService;
import com.kms.module.application.shared.command.key.CreateKeyMaterialCommand;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.security.DekCachePolicy;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.infrastructure.adapter.CaffeineCacheCleanerAdapter;
import com.kms.module.infrastructure.adapter.CaffeineDekCacheProviderAdapter;
import com.kms.module.infrastructure.adapter.InMemoryDataKeyGeneratorAdapter;
import com.kms.module.infrastructure.adapter.InMemoryKeyLifecycleProviderAdapter;
import com.kms.module.infrastructure.adapter.JcaTinkLocalAeadEncryptorAdapter;
import com.kms.module.infrastructure.adapter.NoopKeyCatalogRepositoryAdapter;
import com.kms.module.infrastructure.adapter.SystemClockProviderAdapter;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.infrastructure.crypto.JcaAndTinkLocalAeadEngine;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import com.kms.module.presentation.advice.KmsExceptionHandler;
import com.kms.module.presentation.assembler.BarrierResourceAssembler;
import com.kms.module.presentation.assembler.EnvelopeCryptoResourceAssembler;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import tools.jackson.databind.json.JsonMapper;

/**
 * {@link EnvelopeCryptoController} 與 {@link KmsExceptionHandler} REST API 整合測試（MockMvc）。
 */
class EnvelopeCryptoControllerTest {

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
        ZeroizingCaffeineCache cache = new ZeroizingCaffeineCache(64, Duration.ofMinutes(5));
        SystemClockProviderAdapter clock = new SystemClockProviderAdapter();

        this.keyLifecycleService = new KeyLifecycleCommandService(
                new InMemoryKeyLifecycleProviderAdapter(keyStore),
                new NoopKeyCatalogRepositoryAdapter(),
                new CaffeineCacheCleanerAdapter(cache),
                event -> {
                },
                clock,
                new KeyLifecycleResultAssembler(),
                false
        );

        DekCachePolicy policy = DekCachePolicy.defaultPolicy();
        EnvelopeCryptoCommandService envelopeService = new EnvelopeCryptoCommandService(
                new InMemoryDataKeyGeneratorAdapter(keyStore),
                new CaffeineDekCacheProviderAdapter(cache, policy, clock),
                new JcaTinkLocalAeadEncryptorAdapter(new JcaAndTinkLocalAeadEngine()),
                event -> {
                },
                clock,
                new EnvelopeCryptoResultAssembler(),
                policy,
                false
        );

        EnvelopeCryptoController controller = new EnvelopeCryptoController(
                envelopeService,
                envelopeService,
                envelopeService,
                envelopeService,
                new EnvelopeCryptoResourceAssembler()
        );
        this.mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new KmsExceptionHandler(new BarrierResourceAssembler()))
                .build();
    }

    /**
     * Feature: 信封加密與檔案串流 REST API 完整流程
     * Scenario: 驗證 /seal 快取命中行為、/open 還原與錯誤 AAD 攔截，以及 /stream/seal 與 /stream/open 檔案上下載往返
     *   Given 一把已建立之對稱金鑰 keys/envelope-rest-kek
     *   When 連續呼叫兩次 POST /seal、呼叫 POST /open，並透過 Multipart 上傳檔案測試 /stream/seal 與 /stream/open
     *   Then 首次 /seal 回傳 dekCacheHit=false，第二次回傳 dekCacheHit=true，/open 精準還原明文
     *   And /stream/seal 與 /stream/open 完整還原檔案內容，截斷檔案則回傳 400 INTEGRITY_CHECK_FAILED
     */
    @Test
    void shouldExecuteSingleEnvelopeAndMultipartStreamingViaRestApi() throws Exception {
        KeyRef kek = KeyRef.parse("keys/envelope-rest-kek");
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                kek,
                new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                false
        ));

        String ptB64 = Base64.getEncoder().encodeToString("Envelope PII Secret".getBytes(StandardCharsets.UTF_8));
        MvcResult firstSeal = mockMvc.perform(post("/api/v1/kms/envelope/seal")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "keyRef": "keys/envelope-rest-kek",
                                  "plaintextBase64": "%s",
                                  "aad": { "tenant": "t01", "userId": "u01" }
                                }
                                """.formatted(ptB64)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dekCacheHit").value(false))
                .andExpect(jsonPath("$.keyVersion").value(1))
                .andReturn();

        String cipher1 = jsonMapper.readTree(firstSeal.getResponse().getContentAsString())
                .get("encodedCiphertext").asString();

        mockMvc.perform(post("/api/v1/kms/envelope/seal")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "keyRef": "keys/envelope-rest-kek",
                                  "plaintextBase64": "%s",
                                  "aad": { "tenant": "t01", "userId": "u02" }
                                }
                                """.formatted(ptB64)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dekCacheHit").value(true));

        mockMvc.perform(post("/api/v1/kms/envelope/open")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "encodedCiphertext": "%s",
                                  "aad": { "tenant": "t01", "userId": "u01" }
                                }
                                """.formatted(cipher1)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.plaintextBase64").value(ptB64));

        mockMvc.perform(post("/api/v1/kms/envelope/open")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "encodedCiphertext": "%s",
                                  "aad": { "tenant": "t01", "userId": "u02" }
                                }
                                """.formatted(cipher1)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("INTEGRITY_CHECK_FAILED"));

        // Multipart stream seal -> open round-trip
        byte[] sampleFile = "Large file streaming content with Google Tink AesGcmHkdfStreaming!".repeat(500)
                .getBytes(StandardCharsets.UTF_8);
        MockMultipartFile plainUpload = new MockMultipartFile("file", "sample.txt", "text/plain", sampleFile);

        MvcResult streamSealed = mockMvc.perform(multipart("/api/v1/kms/envelope/stream/seal")
                        .file(plainUpload)
                        .param("keyRef", "keys/envelope-rest-kek")
                        .param("chunkSizeBytes", "8192")
                        .param("aadKey", "bucket")
                        .param("aadValue", "finance"))
                .andExpect(status().isOk())
                .andReturn();

        byte[] encryptedFileBytes = streamSealed.getResponse().getContentAsByteArray();
        assertThat(streamSealed.getResponse().getHeader(HttpHeaders.CONTENT_DISPOSITION))
                .contains("sample.txt.kms");
        MockMultipartFile encryptedUpload = new MockMultipartFile("file", "sample.txt.kms", "application/octet-stream", encryptedFileBytes);

        MvcResult streamOpened = mockMvc.perform(multipart("/api/v1/kms/envelope/stream/open")
                        .file(encryptedUpload)
                        .param("aadKey", "bucket")
                        .param("aadValue", "finance"))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(streamOpened.getResponse().getContentAsByteArray()).isEqualTo(sampleFile);
        assertThat(streamOpened.getResponse().getHeader(HttpHeaders.CONTENT_DISPOSITION))
                .contains("sample.txt")
                .doesNotContain(".kms");

        MockMultipartFile opaqueUpload = new MockMultipartFile("file", "opaque-blob", "application/octet-stream", encryptedFileBytes);
        MvcResult fallbackOpened = mockMvc.perform(multipart("/api/v1/kms/envelope/stream/open")
                        .file(opaqueUpload)
                        .param("aadKey", "bucket")
                        .param("aadValue", "finance"))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(fallbackOpened.getResponse().getHeader(HttpHeaders.CONTENT_DISPOSITION))
                .contains("decrypted.bin");

        byte[] truncatedFileBytes = Arrays.copyOf(encryptedFileBytes, encryptedFileBytes.length - 8);
        MockMultipartFile truncatedUpload = new MockMultipartFile("file", "bad.kms", "application/octet-stream", truncatedFileBytes);
        mockMvc.perform(multipart("/api/v1/kms/envelope/stream/open")
                        .file(truncatedUpload)
                        .param("aadKey", "bucket")
                        .param("aadValue", "finance"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("INTEGRITY_CHECK_FAILED"));
    }
}
