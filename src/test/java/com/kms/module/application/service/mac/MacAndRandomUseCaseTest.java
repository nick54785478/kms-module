package com.kms.module.application.service.mac;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.kms.module.application.assembler.KeyLifecycleResultAssembler;
import com.kms.module.application.assembler.MacAndRandomResultAssembler;
import com.kms.module.application.service.key.KeyLifecycleCommandService;
import com.kms.module.application.shared.command.key.CreateKeyMaterialCommand;
import com.kms.module.application.shared.command.key.RotateKeyCommand;
import com.kms.module.application.shared.command.mac.GenerateRandomBytesCommand;
import com.kms.module.application.shared.command.mac.SignMacCommand;
import com.kms.module.application.shared.command.mac.VerifyMacCommand;
import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.application.shared.dto.mac.MacSignedResult;
import com.kms.module.application.shared.dto.mac.MacVerifiedResult;
import com.kms.module.application.shared.dto.mac.RandomBytesGeneratedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.exception.PurposeMismatchException;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.adapter.CaffeineCacheCleanerAdapter;
import com.kms.module.infrastructure.adapter.InMemoryKeyLifecycleProviderAdapter;
import com.kms.module.infrastructure.adapter.InMemoryMacAndRandomProviderAdapter;
import com.kms.module.infrastructure.adapter.NoopKeyCatalogRepositoryAdapter;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * 模組 06（MAC &amp; Randomness）全部 3 個 UseCase 之 BDD 業務情境測試。
 */
class MacAndRandomUseCaseTest {

    private KeyLifecycleCommandService keyLifecycleService;
    private MacAndRandomCommandService macService;
    private List<AuditEventRecord> auditEvents;

    @BeforeEach
    void setUp() {
        InMemoryBarrierStore barrierStore = new InMemoryBarrierStore();
        BarrierProviderInitializedResult init = barrierStore.initialize(3, 2);
        barrierStore.unseal(init.unsealShares().get(0));
        barrierStore.unseal(init.unsealShares().get(1));

        InMemoryKeyStore keyStore = new InMemoryKeyStore(barrierStore);
        AtomicLong clockMs = new AtomicLong(1_700_000_000_000L);
        this.auditEvents = new ArrayList<>();

        this.keyLifecycleService = new KeyLifecycleCommandService(
                new InMemoryKeyLifecycleProviderAdapter(keyStore),
                new NoopKeyCatalogRepositoryAdapter(),
                new CaffeineCacheCleanerAdapter(new ZeroizingCaffeineCache(64, Duration.ofMinutes(5))),
                event -> {
                },
                clockMs::get,
                new KeyLifecycleResultAssembler(),
                false
        );

        this.macService = new MacAndRandomCommandService(
                new InMemoryMacAndRandomProviderAdapter(keyStore),
                auditEvents::add,
                clockMs::get,
                new MacAndRandomResultAssembler(),
                false
        );
    }

    /**
     * Feature: HMAC-SHA256 與 HMAC-SHA512 簽發、常數時間驗證與防竄改檢查
     * Scenario: 兩種演算法分別產出 32-byte 與 64-byte MAC，驗證通過；竄改資料或 MAC 任一 bit 皆回傳 valid=false
     *   Given 一把 HMAC_SHA256 金鑰與一把 HMAC_SHA512 金鑰
     *   When 分別執行 macSign 與 macVerify，並測試翻轉資料與 MAC 任一 bit
     *   Then HMAC_SHA256 輸出 32 bytes、HMAC_SHA512 輸出 64 bytes，原始驗證為 valid=true
     *   And 竄改資料或 MAC 任一 bit 後驗證皆回傳 valid=false
     */
    @Test
    void shouldSignVerifyAndDetectTamperingForHmacSha256AndSha512() {
        KeyRef mac256Ref = KeyRef.parse("keys/blind-index-hmac256");
        KeyRef mac512Ref = KeyRef.parse("keys/webhook-hmac512");
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                mac256Ref,
                new KeySpec(KeyPurpose.MAC, KeyAlgorithm.HMAC_SHA256, ProtectionLevel.SOFTWARE),
                false
        ));
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                mac512Ref,
                new KeySpec(KeyPurpose.MAC, KeyAlgorithm.HMAC_SHA512, ProtectionLevel.SOFTWARE),
                false
        ));

        byte[] payload = "0912345678".getBytes(StandardCharsets.UTF_8);

        MacSignedResult sig256 = macService.macSign(new SignMacCommand(mac256Ref, payload));
        assertThat(sig256.mac()).hasSize(32);
        assertThat(sig256.algorithm()).isEqualTo(KeyAlgorithm.HMAC_SHA256);
        assertThat(macService.macVerify(new VerifyMacCommand(mac256Ref.withVersion(1), payload, sig256.mac())).valid()).isTrue();

        byte[] tamperedMac = Arrays.copyOf(sig256.mac(), sig256.mac().length);
        tamperedMac[0] ^= 0x01;
        assertThat(macService.macVerify(new VerifyMacCommand(mac256Ref.withVersion(1), payload, tamperedMac)).valid()).isFalse();

        byte[] tamperedData = "0912345679".getBytes(StandardCharsets.UTF_8);
        assertThat(macService.macVerify(new VerifyMacCommand(mac256Ref.withVersion(1), tamperedData, sig256.mac())).valid()).isFalse();

        MacSignedResult sig512 = macService.macSign(new SignMacCommand(mac512Ref, payload));
        assertThat(sig512.mac()).hasSize(64);
        assertThat(sig512.algorithm()).isEqualTo(KeyAlgorithm.HMAC_SHA512);
        assertThat(macService.macVerify(new VerifyMacCommand(mac512Ref.withVersion(1), payload, sig512.mac())).valid()).isTrue();
    }

    /**
     * Feature: HMAC 金鑰輪換版本相容驗證與用途隔離
     * Scenario: 金鑰從 v1 輪換至 v2 後，指定 v1 版本路徑仍可驗證歷史 MAC，新簽發則自動使用 v2；非 MAC 金鑰被拒
     *   Given 一把已於 v1 簽發 MAC 之 HMAC 金鑰與一把 AES 對稱加密金鑰
     *   When 將 HMAC 金鑰輪換至 v2，驗證舊 v1 MAC 並以預設路徑簽發新 MAC
     *   Then v1 路徑驗證舊 MAC 回傳 valid=true，新簽發自動使用 keyVersion=2
     *   And 對 AES 金鑰誤用 macSign 時拋出 PurposeMismatchException
     */
    @Test
    void shouldSupportLegacyVersionVerificationAfterRotationAndEnforceMacPurpose() {
        KeyRef macRef = KeyRef.parse("keys/rotating-hmac");
        KeyRef aesRef = KeyRef.parse("keys/aes-not-mac");
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                macRef,
                new KeySpec(KeyPurpose.MAC, KeyAlgorithm.HMAC_SHA256, ProtectionLevel.SOFTWARE),
                false
        ));
        keyLifecycleService.createKey(new CreateKeyMaterialCommand(
                aesRef,
                new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                false
        ));

        byte[] data = "api-request-body".getBytes(StandardCharsets.UTF_8);
        MacSignedResult v1Mac = macService.macSign(new SignMacCommand(macRef, data));
        assertThat(v1Mac.keyVersion()).isEqualTo(1);

        keyLifecycleService.rotateKey(new RotateKeyCommand(macRef));

        MacVerifiedResult v1Verify = macService.macVerify(new VerifyMacCommand(macRef.withVersion(1), data, v1Mac.mac()));
        assertThat(v1Verify.valid()).isTrue();
        assertThat(v1Verify.keyVersion()).isEqualTo(1);

        MacSignedResult v2Mac = macService.macSign(new SignMacCommand(macRef, data));
        assertThat(v2Mac.keyVersion()).isEqualTo(2);
        assertThat(v2Mac.mac()).isNotEqualTo(v1Mac.mac());

        assertThatThrownBy(() -> macService.macSign(new SignMacCommand(aesRef, data)))
                .isInstanceOf(PurposeMismatchException.class);
    }

    /**
     * Feature: 密碼學安全隨機數產生與邊界防呆 (GenerateRandomBytesUseCase)
     * Scenario: 產生 32 bytes 隨機數封裝於防 Log 洩漏之 SecretBytes，且拒絕小於 8 或大於 1024 bytes 請求
     *   Given 已解封之保險箱
     *   When 呼叫 generateRandomBytes(32) 兩次，並測試邊界外長度 4 與 2048
     *   Then 每次皆回傳 32 bytes 且彼此不重複，SecretBytes.toString() 固定輸出 "[REDACTED]"
     *   And 長度 4 或 2048 必拋出 InvalidKmsArgumentException
     */
    @Test
    void shouldGenerateRedactedRandomBytesAndEnforceLengthBounds() {
        RandomBytesGeneratedResult r1 = macService.generateRandomBytes(GenerateRandomBytesCommand.ofBytes(32));
        RandomBytesGeneratedResult r2 = macService.generateRandomBytes(GenerateRandomBytesCommand.ofBytes(32));

        try (SecretBytes s1 = r1.randomBytes(); SecretBytes s2 = r2.randomBytes()) {
            assertThat(s1.length()).isEqualTo(32);
            assertThat(s1.toString()).isEqualTo("[REDACTED]");
            assertThat(s1.copyOut()).isNotEqualTo(s2.copyOut());
        }

        assertThatThrownBy(() -> GenerateRandomBytesCommand.ofBytes(4))
                .isInstanceOf(InvalidKmsArgumentException.class);
        assertThatThrownBy(() -> GenerateRandomBytesCommand.ofBytes(2048))
                .isInstanceOf(InvalidKmsArgumentException.class);

        assertThat(auditEvents).anyMatch(e -> e.category() == AuditCategory.DATA_ACCESS && e.operation().equals("random.generate"));
    }
}
