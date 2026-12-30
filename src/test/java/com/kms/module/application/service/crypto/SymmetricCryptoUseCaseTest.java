package com.kms.module.application.service.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.kms.module.application.assembler.KeyLifecycleResultAssembler;
import com.kms.module.application.assembler.SymmetricCryptoResultAssembler;
import com.kms.module.application.port.out.audit.AuditTrailRepositoryPort;
import com.kms.module.application.service.audit.AuditCommandService;
import com.kms.module.application.service.key.KeyLifecycleCommandService;
import com.kms.module.application.shared.command.audit.RecordAuditEventCommand;
import com.kms.module.application.shared.command.crypto.DecryptDataCommand;
import com.kms.module.application.shared.command.crypto.EncryptDataCommand;
import com.kms.module.application.shared.command.crypto.RewrapCiphertextCommand;
import com.kms.module.application.shared.command.key.CreateKeyMaterialCommand;
import com.kms.module.application.shared.command.key.RotateKeyCommand;
import com.kms.module.application.shared.command.key.UpdateKeyVersionPolicyCommand;
import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.dto.crypto.CiphertextRewrappedResult;
import com.kms.module.application.shared.dto.crypto.DataDecryptedResult;
import com.kms.module.application.shared.dto.crypto.DataEncryptedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.exception.AuditRecordingFailedException;
import com.kms.module.application.shared.exception.IntegrityCheckFailedException;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.exception.KeyVersionUnusableException;
import com.kms.module.application.shared.exception.PurposeMismatchException;
import com.kms.module.application.shared.security.AadContext;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.adapter.cache.CaffeineCacheCleanerAdapter;
import com.kms.module.infrastructure.adapter.key.InMemoryKeyLifecycleProviderAdapter;
import com.kms.module.infrastructure.adapter.crypto.InMemorySymmetricCryptoProviderAdapter;
import com.kms.module.infrastructure.adapter.key.NoopKeyCatalogRepositoryAdapter;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

/**
 * 模組 03（Symmetric Encryption &amp; Rewrap）全部 3 個 UseCase 之 BDD 業務情境測試。
 */
class SymmetricCryptoUseCaseTest {

    private InMemoryBarrierStore barrierStore;
    private InMemoryKeyStore keyStore;
    private KeyLifecycleCommandService keyLifecycleService;
    private SymmetricCryptoCommandService cryptoService;
    private List<RecordAuditEventCommand> auditEvents;

    @BeforeEach
    void setUp() {
        this.barrierStore = new InMemoryBarrierStore();
        this.keyStore = new InMemoryKeyStore(barrierStore);
        this.auditEvents = new ArrayList<>();
        AtomicLong clockMs = new AtomicLong(1_700_000_000_000L);

        this.keyLifecycleService = new KeyLifecycleCommandService(
                new InMemoryKeyLifecycleProviderAdapter(keyStore),
                new NoopKeyCatalogRepositoryAdapter(),
                new CaffeineCacheCleanerAdapter(new ZeroizingCaffeineCache(64, Duration.ofMinutes(5))),
                cmd -> {
                },
                () -> clockMs.addAndGet(5L),
                new KeyLifecycleResultAssembler()
        );

        this.cryptoService = new SymmetricCryptoCommandService(
                new InMemorySymmetricCryptoProviderAdapter(keyStore),
                auditEvents::add,
                () -> clockMs.addAndGet(5L),
                new SymmetricCryptoResultAssembler()
        );

        BarrierProviderInitializedResult init = barrierStore.initialize(3, 2);
        barrierStore.unseal(init.unsealShares().get(0));
        barrierStore.unseal(init.unsealShares().get(1));
    }

    /**
     * Feature: 直接對稱 AEAD 加密與解密（AES-256-GCM 與 ChaCha20-Poly1305）
     * Scenario: 相同明文連續兩次加密輸出不同 kms:v1: 密文，且使用正確 AAD 可精準還原原始明文
     *   Given 已建立之 AES-256-GCM 與 ChaCha20-Poly1305 對稱金鑰
     *   When 以相同明文與 AAD 連續加密兩次，並執行解密
     *   Then 兩次輸出皆以 kms:v1: 開頭且彼此不同（隨機 Nonce）
     *   And 解密後完整還原原始明文，且記錄 DATA_ACCESS 稽核事件
     */
    @Test
    void shouldEncryptAndDecryptWithRandomNonceAndStandardEnvelope() {
        KeyRef aesRef = KeyRef.parse("keys/token-aes");
        KeyRef chachaRef = KeyRef.parse("keys/token-chacha");
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                aesRef,
                new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                false
        ));
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                chachaRef,
                new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.CHACHA20_POLY1305, ProtectionLevel.SOFTWARE),
                false
        ));

        AadContext aad = AadContext.of(Map.of("tenant", "t01", "userId", "u99"));
        try (SecretBytes pt1 = SecretBytes.fromUtf8("oauth-refresh-token-xyz");
             SecretBytes pt2 = SecretBytes.fromUtf8("oauth-refresh-token-xyz")) {
            DataEncryptedResult enc1 = cryptoService.encrypt(new EncryptDataCommand(aesRef, pt1, aad));
            DataEncryptedResult enc2 = cryptoService.encrypt(new EncryptDataCommand(aesRef, pt2, aad));

            assertThat(enc1.encodedCiphertext()).startsWith("kms:v1:");
            assertThat(enc2.encodedCiphertext()).startsWith("kms:v1:");
            assertThat(enc1.encodedCiphertext()).isNotEqualTo(enc2.encodedCiphertext());
            assertThat(enc1.keyVersion()).isEqualTo(1);

            DataDecryptedResult dec = cryptoService.decrypt(new DecryptDataCommand(enc1.encodedCiphertext(), aad));
            try (SecretBytes recovered = dec.plaintext()) {
                String text = recovered.expose(b -> new String(b, StandardCharsets.UTF_8));
                assertThat(text).isEqualTo("oauth-refresh-token-xyz");
            }
            assertThat(dec.keyRef()).isEqualTo("keys/token-aes");
            assertThat(dec.keyVersion()).isEqualTo(1);

            DataEncryptedResult chachaEnc = cryptoService.encrypt(new EncryptDataCommand(chachaRef, pt1, aad));
            DataDecryptedResult chachaDec = cryptoService.decrypt(new DecryptDataCommand(chachaEnc.encodedCiphertext(), aad));
            try (SecretBytes recovered = chachaDec.plaintext()) {
                String text = recovered.expose(b -> new String(b, StandardCharsets.UTF_8));
                assertThat(text).isEqualTo("oauth-refresh-token-xyz");
            }
        }

        assertThat(auditEvents).isNotEmpty();
        assertThat(auditEvents).allMatch(e -> e.category() == AuditCategory.DATA_ACCESS && e.outcome() == AuditOutcome.SUCCESS);
    }

    /**
     * Feature: AAD 上下文防替換與密文防竄改驗證
     * Scenario: 密文遭修改或解密時傳入不同 AAD 上下文皆必須拋出 IntegrityCheckFailedException
     *   Given 一筆綁定 { tenant: "t01", userId: "u99" } AAD 加密之密文
     *   When 分別以不同 AAD、空 AAD 以及遭翻轉字元的密文執行 decrypt
     *   Then 全數拋出 IntegrityCheckFailedException
     */
    @Test
    void shouldRejectTamperedCiphertextOrMismatchedAad() {
        KeyRef aesRef = KeyRef.parse("keys/aad-guard");
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                aesRef,
                new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                false
        ));

        AadContext originalAad = AadContext.of(Map.of("tenant", "t01", "userId", "u99"));
        DataEncryptedResult encrypted;
        try (SecretBytes pt = SecretBytes.fromUtf8("secret-salary-100000")) {
            encrypted = cryptoService.encrypt(new EncryptDataCommand(aesRef, pt, originalAad));
        }

        AadContext wrongAad = AadContext.of(Map.of("tenant", "t01", "userId", "u88"));
        assertThatThrownBy(() -> cryptoService.decrypt(new DecryptDataCommand(encrypted.encodedCiphertext(), wrongAad)))
                .isInstanceOf(IntegrityCheckFailedException.class);
        assertThatThrownBy(() -> cryptoService.decrypt(new DecryptDataCommand(encrypted.encodedCiphertext(), AadContext.empty())))
                .isInstanceOf(IntegrityCheckFailedException.class);

        String original = encrypted.encodedCiphertext();
        int tamperIndex = original.length() - 5;
        char targetChar = original.charAt(tamperIndex);
        char flipped = (targetChar == 'A') ? 'B' : 'A';
        String tampered = original.substring(0, tamperIndex) + flipped + original.substring(tamperIndex + 1);
        assertThatThrownBy(() -> cryptoService.decrypt(new DecryptDataCommand(tampered, originalAad)))
                .isInstanceOf(IntegrityCheckFailedException.class);
    }

    /**
     * Feature: 金鑰輪換後相容解密、同金鑰無明文 Rewrap 與跨金鑰遷移
     * Scenario: v1 密文在輪換至 v2 後仍可解密，同金鑰 rewrap 升為 v2 (plaintextExposed=false)，
     *           調高 minDecryptionVersion=2 後舊 v1 密文拒解而新 v2 密文正常解密，且支援跨金鑰遷移
     *   Given 一把以 v1 加密的密文與第二把目標對稱金鑰
     *   When 將原金鑰輪換至 v2、執行同金鑰 rewrap、調高 minDecryptionVersion=2，再執行跨金鑰 rewrap
     *   Then 同金鑰 rewrap 產出 newKeyVersion=2 且 plaintextExposed=false
     *   And 調高門檻後舊 v1 密文拋出 KeyVersionUnusableException，新 v2 密文正常還原
     *   And 跨金鑰 rewrap 產出新金鑰路徑之密文且 plaintextExposed=true，可正常還原相同明文
     */
    @Test
    void shouldSupportVersionUpgradeRewrapAndCrossKeyMigration() {
        KeyRef keyA = KeyRef.parse("keys/orders-v1-to-v2");
        KeyRef keyB = KeyRef.parse("keys/orders-migrated-key");
        KeySpec aesSpec = new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE);
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(keyA, aesSpec, false));
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(keyB, aesSpec, false));

        AadContext aad = AadContext.of("orderId", "ORD-2026-001");
        DataEncryptedResult v1Encrypted;
        try (SecretBytes pt = SecretBytes.fromUtf8("credit-card-pan-4111")) {
            v1Encrypted = cryptoService.encrypt(new EncryptDataCommand(keyA, pt, aad));
        }

        keyLifecycleService.rotateKey(new RotateKeyCommand(keyA));

        // v1 still decryptable after rotation
        DataDecryptedResult v1Dec = cryptoService.decrypt(new DecryptDataCommand(v1Encrypted.encodedCiphertext(), aad));
        try (SecretBytes pt = v1Dec.plaintext()) {
            String text = pt.expose(b -> new String(b, StandardCharsets.UTF_8));
            assertThat(text).isEqualTo("credit-card-pan-4111");
        }

        // Same-key native rewrap -> v2
        CiphertextRewrappedResult v2Rewrapped = cryptoService.rewrap(
                new RewrapCiphertextCommand(v1Encrypted.encodedCiphertext(), null, aad)
        );
        assertThat(v2Rewrapped.previousKeyVersion()).isEqualTo(1);
        assertThat(v2Rewrapped.newKeyVersion()).isEqualTo(2);
        assertThat(v2Rewrapped.plaintextExposed()).isFalse();

        // Raise minDecryptionVersion=2 -> v1 fails, v2 succeeds
        keyLifecycleService.updateKeyVersionPolicy(new UpdateKeyVersionPolicyCommand(keyA, 2, null));
        assertThatThrownBy(() -> cryptoService.decrypt(new DecryptDataCommand(v1Encrypted.encodedCiphertext(), aad)))
                .isInstanceOf(KeyVersionUnusableException.class);

        DataDecryptedResult v2Dec = cryptoService.decrypt(new DecryptDataCommand(v2Rewrapped.encodedCiphertext(), aad));
        try (SecretBytes pt = v2Dec.plaintext()) {
            String text = pt.expose(b -> new String(b, StandardCharsets.UTF_8));
            assertThat(text).isEqualTo("credit-card-pan-4111");
        }

        // Cross-key rewrap -> keyB
        CiphertextRewrappedResult crossKey = cryptoService.rewrap(
                new RewrapCiphertextCommand(v2Rewrapped.encodedCiphertext(), keyB, aad)
        );
        assertThat(crossKey.keyRef()).isEqualTo("keys/orders-migrated-key");
        assertThat(crossKey.plaintextExposed()).isTrue();

        DataDecryptedResult migratedDec = cryptoService.decrypt(new DecryptDataCommand(crossKey.encodedCiphertext(), aad));
        try (SecretBytes pt = migratedDec.plaintext()) {
            String text = pt.expose(b -> new String(b, StandardCharsets.UTF_8));
            assertThat(text).isEqualTo("credit-card-pan-4111");
        }
    }

    /**
     * Feature: 安全護欄（64 KiB 大小上限、用途隔離與 Fail-Closed 稽核）
     * Scenario: 超過 64 KiB 明文被攔截、誤用簽章金鑰加密拋出 PurposeMismatchException、Fail-Closed 稽核失敗中止操作
     *   Given 64 KiB + 1 byte 的超大明文與一把 Ed25519 簽章金鑰
     *   When 建構 EncryptDataCommand、誤用 Ed25519 執行加密、以及在 Fail-Closed 稽核故障時加密
     *   Then 分別拋出 InvalidKmsArgumentException、PurposeMismatchException 與 AuditRecordingFailedException
     */
    @Test
    void shouldEnforceSizeLimitPurposeIsolationAndFailClosedAudit() {
        KeyRef aesRef = KeyRef.parse("keys/limit-check");
        KeyRef signRef = KeyRef.parse("keys/sign-only");
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                aesRef,
                new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                false
        ));
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                signRef,
                new KeySpec(KeyPurpose.ASYMMETRIC_SIGN, KeyAlgorithm.ED25519, ProtectionLevel.SOFTWARE),
                false
        ));

        try (SecretBytes oversized = SecretBytes.fromBytes(new byte[EncryptDataCommand.MAX_PLAINTEXT_BYTES + 1])) {
            assertThatThrownBy(() -> new EncryptDataCommand(aesRef, oversized, AadContext.empty()))
                    .isInstanceOf(InvalidKmsArgumentException.class);
        }

        try (SecretBytes pt = SecretBytes.fromUtf8("small-secret")) {
            assertThatThrownBy(() -> cryptoService.encrypt(new EncryptDataCommand(signRef, pt, AadContext.empty())))
                    .isInstanceOf(PurposeMismatchException.class);

            AuditTrailRepositoryPort failingRepo = Mockito.mock(AuditTrailRepositoryPort.class);
            Mockito.when(failingRepo.append(Mockito.any())).thenThrow(new IllegalStateException("audit unavailable"));
            AuditCommandService strictAuditService = new AuditCommandService(
                    failingRepo,
                    event -> {
                    },
                    () -> 1_700_000_000_000L,
                    true
            );
            SymmetricCryptoCommandService strictService = new SymmetricCryptoCommandService(
                    new InMemorySymmetricCryptoProviderAdapter(keyStore),
                    strictAuditService,
                    () -> 1_700_000_000_000L,
                    new SymmetricCryptoResultAssembler()
            );
            assertThatThrownBy(() -> strictService.encrypt(new EncryptDataCommand(aesRef, pt, AadContext.empty())))
                    .isInstanceOf(AuditRecordingFailedException.class);
        }
    }
}
