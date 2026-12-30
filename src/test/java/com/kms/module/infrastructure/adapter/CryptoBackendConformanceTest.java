package com.kms.module.infrastructure.adapter;

import com.kms.module.infrastructure.adapter.clock.SystemClockProviderAdapter;
import com.kms.module.infrastructure.adapter.crypto.InMemorySymmetricCryptoProviderAdapter;
import com.kms.module.infrastructure.adapter.crypto.OpenBaoSymmetricCryptoProviderAdapter;
import com.kms.module.infrastructure.adapter.envelope.CaffeineDekCacheProviderAdapter;
import com.kms.module.infrastructure.adapter.envelope.InMemoryDataKeyGeneratorAdapter;
import com.kms.module.infrastructure.adapter.envelope.JcaTinkLocalAeadEncryptorAdapter;
import com.kms.module.infrastructure.adapter.envelope.OpenBaoDataKeyGeneratorAdapter;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.kms.module.application.assembler.EnvelopeCryptoResultAssembler;
import com.kms.module.application.assembler.SymmetricCryptoResultAssembler;
import com.kms.module.application.port.out.crypto.SymmetricCryptoProviderPort;
import com.kms.module.application.port.out.envelope.DataKeyGeneratorPort;
import com.kms.module.application.service.crypto.SymmetricCryptoCommandService;
import com.kms.module.application.service.envelope.EnvelopeCryptoCommandService;
import com.kms.module.application.shared.command.crypto.DecryptDataCommand;
import com.kms.module.application.shared.command.crypto.EncryptDataCommand;
import com.kms.module.application.shared.command.envelope.OpenDataCommand;
import com.kms.module.application.shared.command.envelope.SealDataCommand;
import com.kms.module.application.shared.dto.crypto.DataDecryptedResult;
import com.kms.module.application.shared.dto.crypto.DataEncryptedResult;
import com.kms.module.application.shared.dto.envelope.DataOpenedResult;
import com.kms.module.application.shared.dto.envelope.DataSealedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.dto.provider.DataKeyGeneratedProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricEncryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricRewrapProviderResult;
import com.kms.module.application.shared.exception.IntegrityCheckFailedException;
import com.kms.module.application.shared.security.AadContext;
import com.kms.module.application.shared.security.DekCachePolicy;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.infrastructure.crypto.JcaAndTinkLocalAeadEngine;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import com.kms.module.infrastructure.openbao.client.OpenBaoTransitCryptoClient;
import com.kms.module.infrastructure.openbao.client.OpenBaoTransitDataKeyClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * 多後端引擎合規測試套件（Conformance Suite）。
 *
 * <p>以同一套標準密碼學合約驗證不同後端引擎（包含記憶體軟體引擎與 OpenBao 適配器）
 * 在對稱加解密、AAD 綁定防竄改與信封加密往返上皆具備 100% 一致行為。
 */
class CryptoBackendConformanceTest {

    record BackendHarness(
            String name,
            SymmetricCryptoProviderPort symmetricPort,
            DataKeyGeneratorPort dataKeyPort
    ) {
        @Override
        public String toString() {
            return name;
        }
    }

    static Stream<BackendHarness> backendHarnesses() {
        KeyRef kek = KeyRef.parse("keys/conformance-kek");
        KeySpec aesSpec = new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE);

        InMemoryKeyStore inMemStore = createUnsealedStore();
        inMemStore.createKey(kek, aesSpec, false);
        BackendHarness inMemoryHarness = new BackendHarness(
                "in-memory",
                new InMemorySymmetricCryptoProviderAdapter(inMemStore),
                new InMemoryDataKeyGeneratorAdapter(inMemStore)
        );

        InMemoryKeyStore openBaoBackedStore = createUnsealedStore();
        openBaoBackedStore.createKey(kek, aesSpec, false);
        InMemorySymmetricCryptoProviderAdapter openBaoSimSym = new InMemorySymmetricCryptoProviderAdapter(openBaoBackedStore);
        InMemoryDataKeyGeneratorAdapter openBaoSimDek = new InMemoryDataKeyGeneratorAdapter(openBaoBackedStore);

        OpenBaoTransitCryptoClient simCryptoClient = new OpenBaoTransitCryptoClient() {
            @Override
            public SymmetricEncryptProviderResult encrypt(KeyRef keyRef, SecretBytes plaintext, byte[] associatedData) {
                SymmetricEncryptProviderResult r = openBaoSimSym.encrypt(keyRef, plaintext, associatedData);
                return new SymmetricEncryptProviderResult(r.rawCiphertext(), r.keyVersion(), "openbao");
            }

            @Override
            public SymmetricDecryptProviderResult decrypt(KeyRef keyRef, int keyVersion, byte[] rawCiphertext, byte[] associatedData) {
                SymmetricDecryptProviderResult r = openBaoSimSym.decrypt(keyRef, keyVersion, rawCiphertext, associatedData);
                return new SymmetricDecryptProviderResult(r.plaintext(), r.keyVersion(), "openbao");
            }

            @Override
            public SymmetricRewrapProviderResult rewrap(KeyRef keyRef, byte[] rawCiphertext, byte[] associatedData) {
                SymmetricRewrapProviderResult r = openBaoSimSym.rewrap(keyRef, 1, rawCiphertext, associatedData);
                return new SymmetricRewrapProviderResult(r.rawCiphertext(), r.newKeyVersion(), "openbao");
            }
        };
        OpenBaoTransitDataKeyClient simDataKeyClient = new OpenBaoTransitDataKeyClient() {
            @Override
            public DataKeyGeneratedProviderResult generateDataKey(KeyRef keyRef) {
                DataKeyGeneratedProviderResult r = openBaoSimDek.generateDataKey(keyRef);
                return new DataKeyGeneratedProviderResult(r.plaintextDek(), r.encryptedDek(), r.keyVersion(), "openbao");
            }

            @Override
            public SecretBytes decryptDataKey(KeyRef keyRef, int keyVersion, byte[] encryptedDek) {
                return openBaoSimDek.decryptDataKey(keyRef, keyVersion, encryptedDek);
            }
        };
        BackendHarness openBaoHarness = new BackendHarness(
                "openbao",
                new OpenBaoSymmetricCryptoProviderAdapter(simCryptoClient),
                new OpenBaoDataKeyGeneratorAdapter(simDataKeyClient)
        );

        return Stream.of(inMemoryHarness, openBaoHarness);
    }

    private static InMemoryKeyStore createUnsealedStore() {
        InMemoryBarrierStore barrier = new InMemoryBarrierStore();
        BarrierProviderInitializedResult init = barrier.initialize(1, 1);
        barrier.unseal(init.unsealShares().get(0));
        return new InMemoryKeyStore(barrier);
    }

    /**
     * Feature: 多後端密碼學合規合約 (Backend Conformance Suite)
     * Scenario: 所有已註冊後端引擎皆須 100% 通過對稱加解密、AAD 綁定驗證與信封加解密一致性合約
     *   Given 任一符合 KMS Outbound Port 規格之後端引擎（in-memory 或 openbao）
     *   When 執行對稱加解密往返、錯誤 AAD 驗章攔截與信封加解密往返
     *   Then 皆須產出標準 kms:v1:... 密文、正確標註 providerId、精準還原明文並攔截任何 AAD 竄改
     */
    @ParameterizedTest
    @MethodSource("backendHarnesses")
    void shouldPassUnifiedSymmetricAndEnvelopeConformanceContract(BackendHarness harness) {
        SystemClockProviderAdapter clock = new SystemClockProviderAdapter();
        ZeroizingCaffeineCache cache = new ZeroizingCaffeineCache(32, Duration.ofMinutes(5));
        KeyRef kek = KeyRef.parse("keys/conformance-kek");
        AadContext aad = AadContext.of(Map.of("env", "conformance", "recordId", "R-100"));

        SymmetricCryptoCommandService symService = new SymmetricCryptoCommandService(
                harness.symmetricPort(),
                cmd -> {
                },
                clock,
                new SymmetricCryptoResultAssembler()
        );

        DataEncryptedResult encrypted;
        try (SecretBytes pt = SecretBytes.fromUtf8("conformance-symmetric-data")) {
            encrypted = symService.encrypt(new EncryptDataCommand(kek, pt, aad));
        }
        assertThat(encrypted.encodedCiphertext()).startsWith("kms:v1:");
        assertThat(encrypted.providerId()).isEqualTo(harness.name());

        DataDecryptedResult decrypted = symService.decrypt(new DecryptDataCommand(encrypted.encodedCiphertext(), aad));
        try (SecretBytes recovered = decrypted.plaintext()) {
            String text = recovered.expose(b -> new String(b, StandardCharsets.UTF_8));
            assertThat(text).isEqualTo("conformance-symmetric-data");
        }

        assertThatThrownBy(() -> symService.decrypt(
                new DecryptDataCommand(encrypted.encodedCiphertext(), AadContext.of(Map.of("env", "wrong")))
        )).isInstanceOf(IntegrityCheckFailedException.class);

        DekCachePolicy dekPolicy = DekCachePolicy.defaultPolicy();
        EnvelopeCryptoCommandService envService = new EnvelopeCryptoCommandService(
                harness.dataKeyPort(),
                new CaffeineDekCacheProviderAdapter(cache, dekPolicy, clock),
                new JcaTinkLocalAeadEncryptorAdapter(new JcaAndTinkLocalAeadEngine()),
                cmd -> {
                },
                clock,
                new EnvelopeCryptoResultAssembler(),
                dekPolicy
        );

        DataSealedResult sealed;
        try (SecretBytes pt = SecretBytes.fromUtf8("conformance-envelope-data")) {
            sealed = envService.seal(new SealDataCommand(kek, pt, aad));
        }
        assertThat(sealed.encodedCiphertext()).startsWith("kms:v1:");
        assertThat(sealed.providerId()).isEqualTo(harness.name());

        DataOpenedResult opened = envService.open(new OpenDataCommand(sealed.encodedCiphertext(), aad));
        try (SecretBytes recovered = opened.plaintext()) {
            String text = recovered.expose(b -> new String(b, StandardCharsets.UTF_8));
            assertThat(text).isEqualTo("conformance-envelope-data");
        }
    }
}
