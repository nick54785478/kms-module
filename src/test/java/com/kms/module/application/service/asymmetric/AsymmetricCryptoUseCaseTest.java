package com.kms.module.application.service.asymmetric;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.kms.module.application.assembler.AsymmetricCryptoResultAssembler;
import com.kms.module.application.assembler.KeyLifecycleResultAssembler;
import com.kms.module.application.port.out.asymmetric.AsymmetricCryptoProviderPort;
import com.kms.module.application.service.key.KeyLifecycleCommandService;
import com.kms.module.application.shared.command.asymmetric.DecryptAsymmetricDataCommand;
import com.kms.module.application.shared.command.asymmetric.SignDataCommand;
import com.kms.module.application.shared.command.asymmetric.VerifySignatureCommand;
import com.kms.module.application.shared.command.audit.RecordAuditEventCommand;
import com.kms.module.application.shared.command.key.CreateKeyMaterialCommand;
import com.kms.module.application.shared.command.key.RotateKeyCommand;
import com.kms.module.application.shared.command.key.UpdateKeyVersionPolicyCommand;
import com.kms.module.application.shared.dto.asymmetric.AsymmetricDataDecryptedResult;
import com.kms.module.application.shared.dto.asymmetric.DataSignedResult;
import com.kms.module.application.shared.dto.asymmetric.SignatureVerifiedResult;
import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.provider.AsymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricPublicKeyProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricSignProviderResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.exception.KeyVersionUnusableException;
import com.kms.module.application.shared.exception.PurposeMismatchException;
import com.kms.module.application.shared.query.asymmetric.GetPublicKeyQuery;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.application.shared.view.asymmetric.PublicKeyGottenView;
import com.kms.module.infrastructure.adapter.cache.CaffeineCacheCleanerAdapter;
import com.kms.module.infrastructure.adapter.asymmetric.CaffeinePublicKeyCacheProviderAdapter;
import com.kms.module.infrastructure.adapter.asymmetric.InMemoryAsymmetricCryptoProviderAdapter;
import com.kms.module.infrastructure.adapter.key.InMemoryKeyLifecycleProviderAdapter;
import com.kms.module.infrastructure.adapter.asymmetric.JcaLocalSignatureVerifierAdapter;
import com.kms.module.infrastructure.adapter.key.NoopKeyCatalogRepositoryAdapter;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.infrastructure.crypto.JcaLocalSignatureVerifier;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * 模組 05（Asymmetric Crypto &amp; Signing）全部 4 個 UseCase 之 BDD 業務情境測試。
 */
class AsymmetricCryptoUseCaseTest {

    private InMemoryKeyStore keyStore;
    private KeyLifecycleCommandService keyLifecycleService;
    private AsymmetricCryptoCommandService commandService;
    private AsymmetricCryptoQueryService queryService;
    private AtomicInteger providerGetPublicKeyCalls;
    private List<RecordAuditEventCommand> auditEvents;

    @BeforeEach
    void setUp() {
        InMemoryBarrierStore barrierStore = new InMemoryBarrierStore();
        BarrierProviderInitializedResult init = barrierStore.initialize(3, 2);
        barrierStore.unseal(init.unsealShares().get(0));
        barrierStore.unseal(init.unsealShares().get(1));

        this.keyStore = new InMemoryKeyStore(barrierStore);
        ZeroizingCaffeineCache sharedCache = new ZeroizingCaffeineCache(64, Duration.ofMinutes(10));
        AtomicLong clockMs = new AtomicLong(1_700_000_000_000L);
        this.providerGetPublicKeyCalls = new AtomicInteger(0);
        this.auditEvents = new ArrayList<>();

        this.keyLifecycleService = new KeyLifecycleCommandService(
                new InMemoryKeyLifecycleProviderAdapter(keyStore),
                new NoopKeyCatalogRepositoryAdapter(),
                new CaffeineCacheCleanerAdapter(sharedCache),
                cmd -> {
                },
                clockMs::get,
                new KeyLifecycleResultAssembler()
        );

        AsymmetricCryptoProviderPort rawProvider = new InMemoryAsymmetricCryptoProviderAdapter(keyStore);
        AsymmetricCryptoProviderPort countingProvider = new AsymmetricCryptoProviderPort() {
            @Override
            public String providerId() {
                return rawProvider.providerId();
            }

            @Override
            public AsymmetricSignProviderResult sign(KeyRef keyRef, byte[] data, boolean prehashed) {
                return rawProvider.sign(keyRef, data, prehashed);
            }

            @Override
            public AsymmetricPublicKeyProviderResult getPublicKey(KeyRef keyRef) {
                providerGetPublicKeyCalls.incrementAndGet();
                return rawProvider.getPublicKey(keyRef);
            }

            @Override
            public AsymmetricDecryptProviderResult asymmetricDecrypt(KeyRef keyRef, byte[] ciphertext) {
                return rawProvider.asymmetricDecrypt(keyRef, ciphertext);
            }

            @Override
            public boolean verifyRemote(KeyRef keyRef, byte[] data, byte[] signature, boolean prehashed) {
                return rawProvider.verifyRemote(keyRef, data, signature, prehashed);
            }
        };

        CaffeinePublicKeyCacheProviderAdapter pubKeyCache = new CaffeinePublicKeyCacheProviderAdapter(sharedCache);
        AsymmetricCryptoResultAssembler assembler = new AsymmetricCryptoResultAssembler();
        this.commandService = new AsymmetricCryptoCommandService(
                countingProvider,
                pubKeyCache,
                new JcaLocalSignatureVerifierAdapter(new JcaLocalSignatureVerifier()),
                auditEvents::add,
                clockMs::get,
                assembler
        );
        this.queryService = new AsymmetricCryptoQueryService(countingProvider, pubKeyCache, assembler);
    }

    /**
     * Feature: 三大非對稱簽章演算法（Ed25519 / ECDSA P-256 / RSA-PSS 2048）簽章與防竄改本地驗章
     * Scenario: 三種演算法簽章後於本地驗章通過，竄改訊息或簽章任一 bit 皆回傳 valid=false；且支援 ECDSA prehashed
     *   Given 三把分別採用 ED25519、EC_P256_SHA256 與 RSA_PSS_2048_SHA256 的簽章金鑰
     *   When 執行簽章、本地驗章，以及對訊息或簽章翻轉 1 bit 後再次驗章
     *   Then 原始資料驗章皆為 valid=true；任何竄改皆回傳 valid=false
     */
    @Test
    void shouldSignAndLocallyVerifyEd25519EcdsaAndRsaPssAndDetectTampering() throws Exception {
        KeyAlgorithm[] algorithms = new KeyAlgorithm[]{
                KeyAlgorithm.ED25519,
                KeyAlgorithm.EC_P256_SHA256,
                KeyAlgorithm.RSA_PSS_2048_SHA256
        };
        byte[] payload = "JWT.header.payload.2026".getBytes(StandardCharsets.UTF_8);

        for (KeyAlgorithm algo : algorithms) {
            KeyRef keyRef = KeyRef.parse("keys/sign-" + algo.name().toLowerCase().replace("_", "-"));
            keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                    keyRef,
                    new KeySpec(KeyPurpose.ASYMMETRIC_SIGN, algo, ProtectionLevel.SOFTWARE),
                    false
            ));

            DataSignedResult signed = commandService.sign(new SignDataCommand(keyRef, payload, false));
            assertThat(signed.algorithm()).isEqualTo(algo);
            assertThat(signed.keyVersion()).isEqualTo(1);
            assertThat(signed.signature()).isNotEmpty();

            KeyRef versionedRef = keyRef.withVersion(signed.keyVersion());
            SignatureVerifiedResult validRes = commandService.verify(
                    new VerifySignatureCommand(versionedRef, payload, signed.signature(), false)
            );
            assertThat(validRes.valid()).isTrue();

            byte[] tamperedData = Arrays.copyOf(payload, payload.length);
            tamperedData[0] ^= 0x01;
            SignatureVerifiedResult badDataRes = commandService.verify(
                    new VerifySignatureCommand(versionedRef, tamperedData, signed.signature(), false)
            );
            assertThat(badDataRes.valid()).isFalse();

            byte[] tamperedSig = Arrays.copyOf(signed.signature(), signed.signature().length);
            tamperedSig[tamperedSig.length - 1] ^= 0x01;
            SignatureVerifiedResult badSigRes = commandService.verify(
                    new VerifySignatureCommand(versionedRef, payload, tamperedSig, false)
            );
            assertThat(badSigRes.valid()).isFalse();
        }

        // Verify ECDSA prehashed SHA-256 digest signing & verification
        KeyRef ecRef = KeyRef.parse("keys/sign-ec-p256-sha256");
        byte[] sha256Digest = MessageDigest.getInstance("SHA-256").digest(payload);
        DataSignedResult prehashedSig = commandService.sign(new SignDataCommand(ecRef, sha256Digest, true));
        SignatureVerifiedResult prehashedVerified = commandService.verify(
                new VerifySignatureCommand(ecRef.withVersion(1), sha256Digest, prehashedSig.signature(), true)
        );
        assertThat(prehashedVerified.valid()).isTrue();
    }

    /**
     * Feature: 本地公鑰 Caffeine 快取效能（100 次驗章僅拉取 1 次公鑰）與版本停用聯動失效
     * Scenario: 連續執行 100 次 verify() 僅觸發 1 次底層 getPublicKey()；停用舊版後快取即刻失效並拒絕舊版驗章
     *   Given 一把已簽章之 Ed25519 金鑰
     *   When 連續呼叫 verify() 100 次
     *   Then 底層 getPublicKey() 總計僅呼叫 1 次，後 99 次皆回傳 publicKeyCacheHit=true
     *   When 輪換至 v2 並將 minDecryptionVersion 調高至 2
     *   Then v1 公鑰快取立即失效，再次以 v1 驗章拋出 KeyVersionUnusableException
     */
    @Test
    void shouldCachePublicKeyAcross100VerificationsAndInvalidateOnVersionConfigChange() {
        KeyRef keyRef = KeyRef.parse("keys/jwt-ed25519");
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                keyRef,
                new KeySpec(KeyPurpose.ASYMMETRIC_SIGN, KeyAlgorithm.ED25519, ProtectionLevel.SOFTWARE),
                false
        ));

        byte[] payload = "oidc-access-token".getBytes(StandardCharsets.UTF_8);
        DataSignedResult signed = commandService.sign(new SignDataCommand(keyRef, payload, false));
        KeyRef v1Ref = keyRef.withVersion(1);

        for (int i = 1; i <= 100; i++) {
            SignatureVerifiedResult res = commandService.verify(
                    new VerifySignatureCommand(v1Ref, payload, signed.signature(), false)
            );
            assertThat(res.valid()).isTrue();
            assertThat(res.publicKeyCacheHit()).isEqualTo(i > 1);
        }
        assertThat(providerGetPublicKeyCalls.get()).isEqualTo(1);

        keyLifecycleService.rotateKey(new RotateKeyCommand(keyRef));
        keyLifecycleService.updateKeyVersionPolicy(new UpdateKeyVersionPolicyCommand(keyRef, 2, null));

        assertThatThrownBy(() -> commandService.verify(
                new VerifySignatureCommand(v1Ref, payload, signed.signature(), false)
        )).isInstanceOf(KeyVersionUnusableException.class);
    }

    /**
     * Feature: 匯出標準 X.509 PEM 公鑰供外部獨立驗章與 RSA-OAEP 非對稱加密／解密及用途隔離
     * Scenario: 匯出 Ed25519 PEM 公鑰以外部獨立 JCA 驗章成功；以匯出之 RSA-OAEP 公鑰加密並呼叫 asymmetricDecrypt 還原明文；
     *           對 ASYMMETRIC_SIGN 金鑰呼叫 asymmetricDecrypt 拋出 PurposeMismatchException
     *   Given 一把 Ed25519 簽章金鑰與一把 RSA_OAEP_2048_SHA256 非對稱解密金鑰
     *   When 匯出公鑰 PEM 供外部獨立驗章與 RSA-OAEP 加密，並呼叫 asymmetricDecrypt
     *   Then 外部獨立驗章回傳 true、asymmetricDecrypt 完整還原明文
     *   And 對簽章金鑰誤用 asymmetricDecrypt 時必拋出 PurposeMismatchException
     */
    @Test
    void shouldExportStandardPemForExternalVerifyAndDecryptRsaOaepWithPurposeIsolation() throws Exception {
        KeyRef edRef = KeyRef.parse("keys/external-ed25519");
        KeyRef rsaDecryptRef = KeyRef.parse("keys/partner-rsa-oaep");
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                edRef,
                new KeySpec(KeyPurpose.ASYMMETRIC_SIGN, KeyAlgorithm.ED25519, ProtectionLevel.SOFTWARE),
                false
        ));
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                rsaDecryptRef,
                new KeySpec(KeyPurpose.ASYMMETRIC_DECRYPT, KeyAlgorithm.RSA_OAEP_2048_SHA256, ProtectionLevel.SOFTWARE),
                false
        ));

        byte[] contract = "signed-webhook-event".getBytes(StandardCharsets.UTF_8);
        DataSignedResult signed = commandService.sign(new SignDataCommand(edRef, contract, false));
        PublicKeyGottenView edPubView = queryService.getPublicKey(new GetPublicKeyQuery(edRef));
        assertThat(edPubView.pem()).startsWith("-----BEGIN PUBLIC KEY-----");

        // Independent external JCA verification using only the exported PEM
        String pemBody = edPubView.pem()
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s+", "");
        PublicKey externalEdPub = KeyFactory.getInstance("Ed25519")
                .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(pemBody)));
        Signature externalVerifier = Signature.getInstance("Ed25519");
        externalVerifier.initVerify(externalEdPub);
        externalVerifier.update(contract);
        assertThat(externalVerifier.verify(signed.signature())).isTrue();

        // External RSA-OAEP-SHA256 encryption using exported public key -> KMS asymmetricDecrypt
        PublicKeyGottenView rsaPubView = queryService.getPublicKey(new GetPublicKeyQuery(rsaDecryptRef));
        PublicKey rsaPub = KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(rsaPubView.der()));
        Cipher rsaEncryptor = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        rsaEncryptor.init(
                Cipher.ENCRYPT_MODE,
                rsaPub,
                new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)
        );
        byte[] rsaCiphertext = rsaEncryptor.doFinal("partner-submitted-secret".getBytes(StandardCharsets.UTF_8));

        AsymmetricDataDecryptedResult decrypted = commandService.asymmetricDecrypt(
                new DecryptAsymmetricDataCommand(rsaDecryptRef, rsaCiphertext)
        );
        try (SecretBytes pt = decrypted.plaintext()) {
            String text = pt.expose(b -> new String(b, StandardCharsets.UTF_8));
            assertThat(text).isEqualTo("partner-submitted-secret");
        }

        // Calling asymmetricDecrypt on ASYMMETRIC_SIGN key -> PurposeMismatchException
        assertThatThrownBy(() -> commandService.asymmetricDecrypt(
                new DecryptAsymmetricDataCommand(edRef, rsaCiphertext)
        )).isInstanceOf(PurposeMismatchException.class);

        assertThat(auditEvents).anyMatch(e -> e.category() == AuditCategory.DATA_ACCESS && e.operation().equals("asymmetric.sign"));
        assertThat(auditEvents).anyMatch(e -> e.category() == AuditCategory.DATA_ACCESS && e.operation().equals("asymmetric.decrypt"));
    }
}
