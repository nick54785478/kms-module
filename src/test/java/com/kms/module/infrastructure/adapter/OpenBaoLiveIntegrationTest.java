package com.kms.module.infrastructure.adapter;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.kms.module.application.port.in.asymmetric.GetPublicKeyUseCase;
import com.kms.module.application.port.in.asymmetric.SignDataUseCase;
import com.kms.module.application.port.in.asymmetric.VerifySignatureUseCase;
import com.kms.module.application.port.in.barrier.GetBarrierStatusUseCase;
import com.kms.module.application.port.in.crypto.DecryptDataUseCase;
import com.kms.module.application.port.in.crypto.EncryptDataUseCase;
import com.kms.module.application.port.in.crypto.RewrapCiphertextUseCase;
import com.kms.module.application.port.in.envelope.OpenDataUseCase;
import com.kms.module.application.port.in.envelope.OpenStreamUseCase;
import com.kms.module.application.port.in.envelope.SealDataUseCase;
import com.kms.module.application.port.in.envelope.SealStreamUseCase;
import com.kms.module.application.port.in.key.CreateKeyMaterialUseCase;
import com.kms.module.application.port.in.key.GetKeyMaterialUseCase;
import com.kms.module.application.port.in.key.ImportKeyVersionUseCase;
import com.kms.module.application.port.in.key.ListKeyMaterialsUseCase;
import com.kms.module.application.port.in.key.PurgeKeyUseCase;
import com.kms.module.application.port.in.key.RotateKeyUseCase;
import com.kms.module.application.port.in.key.TrimKeyVersionsUseCase;
import com.kms.module.application.port.in.key.UpdateKeyDeletionProtectionUseCase;
import com.kms.module.application.port.in.key.UpdateKeyVersionPolicyUseCase;
import com.kms.module.application.port.in.mac.GenerateRandomBytesUseCase;
import com.kms.module.application.port.in.mac.SignMacUseCase;
import com.kms.module.application.port.in.mac.VerifyMacUseCase;
import com.kms.module.application.shared.command.asymmetric.SignDataCommand;
import com.kms.module.application.shared.command.asymmetric.VerifySignatureCommand;
import com.kms.module.application.shared.command.crypto.DecryptDataCommand;
import com.kms.module.application.shared.command.crypto.EncryptDataCommand;
import com.kms.module.application.shared.command.crypto.RewrapCiphertextCommand;
import com.kms.module.application.shared.command.envelope.OpenDataCommand;
import com.kms.module.application.shared.command.envelope.OpenStreamCommand;
import com.kms.module.application.shared.command.envelope.SealDataCommand;
import com.kms.module.application.shared.command.envelope.SealStreamCommand;
import com.kms.module.application.shared.command.key.CreateKeyMaterialCommand;
import com.kms.module.application.shared.command.key.ImportKeyVersionCommand;
import com.kms.module.application.shared.command.key.PurgeKeyCommand;
import com.kms.module.application.shared.command.key.RotateKeyCommand;
import com.kms.module.application.shared.command.key.TrimKeyVersionsCommand;
import com.kms.module.application.shared.command.key.UpdateKeyDeletionProtectionCommand;
import com.kms.module.application.shared.command.key.UpdateKeyVersionPolicyCommand;
import com.kms.module.application.shared.command.mac.GenerateRandomBytesCommand;
import com.kms.module.application.shared.command.mac.SignMacCommand;
import com.kms.module.application.shared.command.mac.VerifyMacCommand;
import com.kms.module.application.shared.dto.asymmetric.DataSignedResult;
import com.kms.module.application.shared.dto.asymmetric.SignatureVerifiedResult;
import com.kms.module.application.shared.dto.barrier.BarrierStatus;
import com.kms.module.application.shared.dto.crypto.CiphertextRewrappedResult;
import com.kms.module.application.shared.dto.crypto.DataDecryptedResult;
import com.kms.module.application.shared.dto.crypto.DataEncryptedResult;
import com.kms.module.application.shared.dto.envelope.DataOpenedResult;
import com.kms.module.application.shared.dto.envelope.DataSealedResult;
import com.kms.module.application.shared.dto.key.KeyDeletionProtectionUpdatedResult;
import com.kms.module.application.shared.dto.key.KeyMaterialCreatedResult;
import com.kms.module.application.shared.dto.key.KeyRotatedResult;
import com.kms.module.application.shared.dto.key.KeyVersionImportedResult;
import com.kms.module.application.shared.dto.key.KeyVersionPolicyUpdatedResult;
import com.kms.module.application.shared.dto.key.KeyVersionsTrimmedResult;
import com.kms.module.application.shared.dto.mac.MacSignedResult;
import com.kms.module.application.shared.dto.mac.MacVerifiedResult;
import com.kms.module.application.shared.dto.mac.RandomBytesGeneratedResult;
import com.kms.module.application.shared.exception.IntegrityCheckFailedException;
import com.kms.module.application.shared.query.asymmetric.GetPublicKeyQuery;
import com.kms.module.application.shared.query.barrier.GetBarrierStatusQuery;
import com.kms.module.application.shared.query.key.GetKeyMaterialQuery;
import com.kms.module.application.shared.query.key.ListKeyMaterialsQuery;
import com.kms.module.application.shared.security.AadContext;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.application.shared.view.asymmetric.PublicKeyGottenView;
import com.kms.module.application.shared.view.barrier.BarrierStatusGottenView;
import com.kms.module.application.shared.view.key.KeyMaterialGottenView;
import com.kms.module.application.shared.view.key.KeyMaterialSearchedView;
import com.kms.module.config.KmsAutoConfiguration;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

/**
 * 真實 OpenBao 2.6.6 中間件端對端實機整合測試。
 *
 * <p>預設離線建置時自動略過；當環境變數 {@code KMS_OPENBAO_LIVE_TEST=true} 且設定
 * {@code KMS_OPENBAO_TOKEN} 時啟用，直接對接運作中之 OpenBao（預設 {@code http://localhost:8200}）
 * 驗證模組 01 與 02 完整流程，並於 {@code finally} 自動清除所有暫時建立之測試金鑰。
 */
@EnabledIfEnvironmentVariable(named = "KMS_OPENBAO_LIVE_TEST", matches = "true")
@SpringBootTest(
        classes = OpenBaoLiveIntegrationTest.LiveTestApplication.class,
        webEnvironment = SpringBootTest.WebEnvironment.NONE
)
@ActiveProfiles("openbao")
class OpenBaoLiveIntegrationTest {

    @SpringBootConfiguration
    @ImportAutoConfiguration(KmsAutoConfiguration.class)
    static class LiveTestApplication {
    }

    @Autowired
    private GetBarrierStatusUseCase getBarrierStatusUseCase;

    @Autowired
    private CreateKeyMaterialUseCase createKeyMaterialUseCase;

    @Autowired
    private GetKeyMaterialUseCase getKeyMaterialUseCase;

    @Autowired
    private ListKeyMaterialsUseCase listKeyMaterialsUseCase;

    @Autowired
    private RotateKeyUseCase rotateKeyUseCase;

    @Autowired
    private UpdateKeyVersionPolicyUseCase updateKeyVersionPolicyUseCase;

    @Autowired
    private UpdateKeyDeletionProtectionUseCase updateKeyDeletionProtectionUseCase;

    @Autowired
    private TrimKeyVersionsUseCase trimKeyVersionsUseCase;

    @Autowired
    private PurgeKeyUseCase purgeKeyUseCase;

    @Autowired
    private ImportKeyVersionUseCase importKeyVersionUseCase;

    @Autowired
    private EncryptDataUseCase encryptDataUseCase;

    @Autowired
    private DecryptDataUseCase decryptDataUseCase;

    @Autowired
    private RewrapCiphertextUseCase rewrapCiphertextUseCase;

    @Autowired
    private SealDataUseCase sealDataUseCase;

    @Autowired
    private OpenDataUseCase openDataUseCase;

    @Autowired
    private SealStreamUseCase sealStreamUseCase;

    @Autowired
    private OpenStreamUseCase openStreamUseCase;

    @Autowired
    private SignDataUseCase signDataUseCase;

    @Autowired
    private VerifySignatureUseCase verifySignatureUseCase;

    @Autowired
    private GetPublicKeyUseCase getPublicKeyUseCase;

    @Autowired
    private SignMacUseCase signMacUseCase;

    @Autowired
    private VerifyMacUseCase verifyMacUseCase;

    @Autowired
    private GenerateRandomBytesUseCase generateRandomBytesUseCase;

    /**
     * Feature: 真實 OpenBao 2.6.6 中間件端對端介接驗證
     * Scenario: 連線至已解封之 OpenBao 2.6.6，驗證狀態查詢、自動啟用 Transit、對稱/非對稱/HMAC 建鑰、
     *           輪換、門檻更新、裁剪、BYOK 匯入與最終自動清理
     *   Given 本機執行中且已解封之 OpenBao 2.6.6 容器（http://localhost:8200）與有效 Token
     *   When 透過 KMS Module UseCase 依序執行狀態查詢、建立 AES/Ed25519/HMAC 金鑰、輪換、更新組態、裁剪與 BYOK 匯入
     *   Then 所有操作皆由真實 OpenBao 2.6.6 正確處理並回傳 providerId="openbao" 與正確版本/公鑰資訊
     *   And 測試結束後所有暫時測試金鑰皆已透過 purgeKey 清除不殘留
     */
    @Test
    void shouldExecuteFullLifecycleAgainstRealOpenBaoServer() throws Exception {
        BarrierStatusGottenView barrierView = getBarrierStatusUseCase.getStatus(GetBarrierStatusQuery.current());
        assertThat(barrierView.initialized()).isTrue();
        assertThat(barrierView.status()).isEqualTo(BarrierStatus.UNSEALED);

        String suffix = UUID.randomUUID().toString().substring(0, 8);
        KeyRef aesRef = KeyRef.parse("keys/live-aes-" + suffix);
        KeyRef edRef = KeyRef.parse("keys/live-ed25519-" + suffix);
        KeyRef hmacRef = KeyRef.parse("keys/live-hmac-" + suffix);
        KeyRef byokRef = KeyRef.parse("keys/live-byok-" + suffix);

        try {
            // 1. 對稱 AES-256-GCM 建鑰、加密、解密、輪換、無明文 Rewrap、組態更新、裁剪
            KeyMaterialCreatedResult aesCreated = createKeyMaterialUseCase.createKey(new CreateKeyMaterialCommand(
                    aesRef,
                    new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                    true
            ));
            assertThat(aesCreated.providerId()).isEqualTo("openbao");
            assertThat(aesCreated.latestVersion()).isEqualTo(1);

            AadContext aad = AadContext.of(Map.of("tenant", "live-test", "recordId", suffix));
            DataEncryptedResult v1NoAadCipher;
            DataEncryptedResult v1WithAadCipher;
            try (SecretBytes pt = SecretBytes.fromUtf8("real-openbao-symmetric-secret")) {
                v1NoAadCipher = encryptDataUseCase.encrypt(new EncryptDataCommand(aesRef, pt, AadContext.empty()));
                v1WithAadCipher = encryptDataUseCase.encrypt(new EncryptDataCommand(aesRef, pt, aad));
            }
            assertThat(v1NoAadCipher.encodedCiphertext()).startsWith("kms:v1:");
            assertThat(v1WithAadCipher.encodedCiphertext()).startsWith("kms:v1:");
            assertThat(v1WithAadCipher.keyVersion()).isEqualTo(1);
            assertThat(v1WithAadCipher.providerId()).isEqualTo("openbao");

            DataDecryptedResult v1Dec = decryptDataUseCase.decrypt(
                    new DecryptDataCommand(v1WithAadCipher.encodedCiphertext(), aad)
            );
            try (SecretBytes recovered = v1Dec.plaintext()) {
                String text = recovered.expose(b -> new String(b, StandardCharsets.UTF_8));
                assertThat(text).isEqualTo("real-openbao-symmetric-secret");
            }

            assertThatThrownBy(() -> decryptDataUseCase.decrypt(
                    new DecryptDataCommand(v1WithAadCipher.encodedCiphertext(), AadContext.of("tenant", "tampered"))
            )).isInstanceOf(IntegrityCheckFailedException.class);

            KeyRotatedResult rotated = rotateKeyUseCase.rotateKey(new RotateKeyCommand(aesRef));
            assertThat(rotated.latestVersion()).isEqualTo(2);

            // 無 AAD 密文：直接呼叫 OpenBao 原生 /v1/transit/rewrap（零明文暴露）
            CiphertextRewrappedResult v2NativeRewrapped = rewrapCiphertextUseCase.rewrap(
                    new RewrapCiphertextCommand(v1NoAadCipher.encodedCiphertext(), null, AadContext.empty())
            );
            assertThat(v2NativeRewrapped.previousKeyVersion()).isEqualTo(1);
            assertThat(v2NativeRewrapped.newKeyVersion()).isEqualTo(2);
            assertThat(v2NativeRewrapped.plaintextExposed()).isFalse();

            // 含 AAD 密文：自動降級受控重加密並誠實標記 plaintextExposed=true
            CiphertextRewrappedResult v2AadRewrapped = rewrapCiphertextUseCase.rewrap(
                    new RewrapCiphertextCommand(v1WithAadCipher.encodedCiphertext(), null, aad)
            );
            assertThat(v2AadRewrapped.previousKeyVersion()).isEqualTo(1);
            assertThat(v2AadRewrapped.newKeyVersion()).isEqualTo(2);
            assertThat(v2AadRewrapped.plaintextExposed()).isTrue();

            KeyVersionPolicyUpdatedResult policyUpdated = updateKeyVersionPolicyUseCase.updateKeyVersionPolicy(
                    new UpdateKeyVersionPolicyCommand(aesRef, 2, 2)
            );
            assertThat(policyUpdated.minDecryptionVersion()).isEqualTo(2);
            assertThat(policyUpdated.minEncryptionVersion()).isEqualTo(2);

            KeyDeletionProtectionUpdatedResult deletionUpdated =
                    updateKeyDeletionProtectionUseCase.updateKeyDeletionProtection(
                            new UpdateKeyDeletionProtectionCommand(aesRef, true)
                    );
            assertThat(deletionUpdated.deletionAllowed()).isTrue();

            KeyVersionsTrimmedResult trimmed = trimKeyVersionsUseCase.trimKeyVersions(
                    new TrimKeyVersionsCommand(aesRef, 2)
            );
            assertThat(trimmed.minAvailableVersion()).isEqualTo(2);

            DataDecryptedResult v2NativeDec = decryptDataUseCase.decrypt(
                    new DecryptDataCommand(v2NativeRewrapped.encodedCiphertext(), AadContext.empty())
            );
            try (SecretBytes recovered = v2NativeDec.plaintext()) {
                String text = recovered.expose(b -> new String(b, StandardCharsets.UTF_8));
                assertThat(text).isEqualTo("real-openbao-symmetric-secret");
            }

            DataDecryptedResult v2AadDec = decryptDataUseCase.decrypt(
                    new DecryptDataCommand(v2AadRewrapped.encodedCiphertext(), aad)
            );
            try (SecretBytes recovered = v2AadDec.plaintext()) {
                String text = recovered.expose(b -> new String(b, StandardCharsets.UTF_8));
                assertThat(text).isEqualTo("real-openbao-symmetric-secret");
            }

            // 1B. 模組 04：真實 OpenBao DataKey 信封加密（含 DEK 快取命中）與 Tink 串流分塊加密
            DataSealedResult env1;
            DataSealedResult env2;
            try (SecretBytes pt = SecretBytes.fromUtf8("real-openbao-envelope-pii")) {
                env1 = sealDataUseCase.seal(new SealDataCommand(aesRef, pt, aad));
                env2 = sealDataUseCase.seal(new SealDataCommand(aesRef, pt, aad));
            }
            assertThat(env1.dekCacheHit()).isFalse();
            assertThat(env2.dekCacheHit()).isTrue();
            assertThat(env1.providerId()).isEqualTo("openbao");
            DataOpenedResult opened = openDataUseCase.open(new OpenDataCommand(env2.encodedCiphertext(), aad));
            try (SecretBytes pt = opened.plaintext()) {
                String text = pt.expose(b -> new String(b, StandardCharsets.UTF_8));
                assertThat(text).isEqualTo("real-openbao-envelope-pii");
            }

            byte[] streamPayload = new byte[128 * 1024];
            new SecureRandom().nextBytes(streamPayload);
            ByteArrayOutputStream cipherStreamOut = new ByteArrayOutputStream();
            try (OutputStream encOut = sealStreamUseCase.wrapEncryptingStream(
                    new SealStreamCommand(aesRef, aad, 16 * 1024),
                    cipherStreamOut
            )) {
                encOut.write(streamPayload);
            }
            ByteArrayOutputStream plainStreamOut = new ByteArrayOutputStream();
            try (InputStream decIn = openStreamUseCase.wrapDecryptingStream(
                    new OpenStreamCommand(aad),
                    new ByteArrayInputStream(cipherStreamOut.toByteArray())
            )) {
                decIn.transferTo(plainStreamOut);
            }
            assertThat(plainStreamOut.toByteArray()).isEqualTo(streamPayload);

            // 2. 非對稱 Ed25519 建鑰、公鑰 X.509 正規化匯出、OpenBao 簽章與本地快取驗章
            createKeyMaterialUseCase.createKey(new CreateKeyMaterialCommand(
                    edRef,
                    new KeySpec(KeyPurpose.ASYMMETRIC_SIGN, KeyAlgorithm.ED25519, ProtectionLevel.SOFTWARE),
                    true
            ));
            KeyMaterialGottenView edView = getKeyMaterialUseCase.getKey(new GetKeyMaterialQuery(edRef));
            assertThat(edView.exportable()).isFalse();
            assertThat(edView.versions()).hasSize(1);
            assertThat(edView.versions().get(0).publicKeyPem()).isNotBlank();
            assertThat(edView.versions().get(0).createdAtMs()).isPositive();

            byte[] msgToSign = "real-openbao-ed25519-jwt".getBytes(StandardCharsets.UTF_8);
            DataSignedResult edSigned = signDataUseCase.sign(new SignDataCommand(edRef, msgToSign, false));
            PublicKeyGottenView edPub = getPublicKeyUseCase.getPublicKey(new GetPublicKeyQuery(edRef.withVersion(1)));
            assertThat(edPub.pem()).startsWith("-----BEGIN PUBLIC KEY-----");
            SignatureVerifiedResult edVerified = verifySignatureUseCase.verify(
                    new VerifySignatureCommand(edRef.withVersion(1), msgToSign, edSigned.signature(), false)
            );
            assertThat(edVerified.valid()).isTrue();
            assertThat(edVerified.publicKeyCacheHit()).isTrue();

            // 3. HMAC-SHA256 建鑰、計算 MAC、驗證與 OpenBao 安全隨機數
            KeyMaterialCreatedResult hmacCreated = createKeyMaterialUseCase.createKey(new CreateKeyMaterialCommand(
                    hmacRef,
                    new KeySpec(KeyPurpose.MAC, KeyAlgorithm.HMAC_SHA256, ProtectionLevel.SOFTWARE),
                    true
            ));
            assertThat(hmacCreated.latestVersion()).isEqualTo(1);

            byte[] macPayload = "real-openbao-blind-index".getBytes(StandardCharsets.UTF_8);
            MacSignedResult macSigned = signMacUseCase.macSign(new SignMacCommand(hmacRef, macPayload));
            assertThat(macSigned.mac()).hasSize(32);
            MacVerifiedResult macVerified = verifyMacUseCase.macVerify(
                    new VerifyMacCommand(hmacRef.withVersion(1), macPayload, macSigned.mac())
            );
            assertThat(macVerified.valid()).isTrue();

            RandomBytesGeneratedResult rand = generateRandomBytesUseCase.generateRandomBytes(
                    GenerateRandomBytesCommand.ofBytes(32)
            );
            try (SecretBytes secretRand = rand.randomBytes()) {
                assertThat(secretRand.length()).isEqualTo(32);
            }

            // 4. BYOK 真實 RSA-4096 OAEP-SHA256 + RFC 5649 AES-KWP 包裹匯入 OpenBao
            byte[] rawByokBytes = new byte[32];
            new SecureRandom().nextBytes(rawByokBytes);
            SecretBytes rawByokSecret = SecretBytes.fromBytes(rawByokBytes);
            KeyVersionImportedResult byokImported = importKeyVersionUseCase.importKeyVersion(
                    new ImportKeyVersionCommand(
                            byokRef,
                            new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                            rawByokSecret,
                            true
                    )
            );
            assertThat(byokImported.importedVersion()).isEqualTo(1);
            assertThat(byokImported.providerId()).isEqualTo("openbao");
            assertThat(rawByokSecret.isZeroized()).isTrue();

            updateKeyDeletionProtectionUseCase.updateKeyDeletionProtection(
                    new UpdateKeyDeletionProtectionCommand(byokRef, true)
            );

            // 5. 前綴查詢確認全部 4 把測試金鑰存在於 OpenBao Transit
            KeyMaterialSearchedView listView = listKeyMaterialsUseCase.listKeys(new ListKeyMaterialsQuery("keys/live-"));
            assertThat(listView.keyRefs()).contains(
                    aesRef.canonicalKeyPath(),
                    edRef.canonicalKeyPath(),
                    hmacRef.canonicalKeyPath(),
                    byokRef.canonicalKeyPath()
            );
        } finally {
            safePurge(aesRef);
            safePurge(edRef);
            safePurge(hmacRef);
            safePurge(byokRef);
        }
    }

    private void safePurge(KeyRef keyRef) {
        try {
            purgeKeyUseCase.purgeKey(new PurgeKeyCommand(keyRef, true));
        } catch (RuntimeException ignored) {
            // Cleanup best-effort when an earlier step failed before key creation.
        }
    }
}
