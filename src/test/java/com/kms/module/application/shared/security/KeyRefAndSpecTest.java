package com.kms.module.application.shared.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.exception.PurposeMismatchException;
import org.junit.jupiter.api.Test;

/**
 * {@link KeyRef} 與 {@link KeySpec} 安全基元驗證測試。
 */
class KeyRefAndSpecTest {

    /**
     * Feature: 金鑰路徑識別符解析 (KeyRef)
     * Scenario: 解析合法的簡化路徑與 Google KMS 完整階層路徑（含版本切換）
     *   Given 符合格式的簡化路徑與完整 GCP 階層路徑字串
     *   When 呼叫 KeyRef.parse 並操作 withVersion 與 withoutVersion
     *   Then 應正確抽取 canonicalKeyPath、version 與 fullPath
     */
    @Test
    void shouldParseValidShortAndFullKeyRefs() {
        KeyRef shortRef = KeyRef.parse("keys/payment-kek/versions/2");
        assertThat(shortRef.canonicalKeyPath()).isEqualTo("keys/payment-kek");
        assertThat(shortRef.hasVersion()).isTrue();
        assertThat(shortRef.version()).isEqualTo(2);
        assertThat(shortRef.fullPath()).isEqualTo("keys/payment-kek/versions/2");
        assertThat(shortRef.withoutVersion().fullPath()).isEqualTo("keys/payment-kek");
        assertThat(shortRef.withVersion(5).fullPath()).isEqualTo("keys/payment-kek/versions/5");

        KeyRef fullRef = KeyRef.parse(
                "projects/fin-prod/locations/asia-east1/keyRings/billing/cryptoKeys/invoice-kek/cryptoKeyVersions/3"
        );
        assertThat(fullRef.canonicalKeyPath())
                .isEqualTo("projects/fin-prod/locations/asia-east1/keyRings/billing/cryptoKeys/invoice-kek");
        assertThat(fullRef.version()).isEqualTo(3);
        assertThat(fullRef.withVersion(4).fullPath())
                .isEqualTo("projects/fin-prod/locations/asia-east1/keyRings/billing/cryptoKeys/invoice-kek/cryptoKeyVersions/4");
    }

    /**
     * Feature: 金鑰路徑防注入與路徑穿越保護 (KeyRef)
     * Scenario: 拒絕包含路徑穿越、空字串、非法字元或版本號小於 1 的輸入
     *   Given 多組惡意或格式錯誤的金鑰路徑字串
     *   When 呼叫 KeyRef.parse 或 withVersion(0)
     *   Then 皆必須拋出 InvalidKmsArgumentException
     */
    @Test
    void shouldRejectInvalidOrTraversalKeyRefs() {
        assertThatThrownBy(() -> KeyRef.parse(null)).isInstanceOf(InvalidKmsArgumentException.class);
        assertThatThrownBy(() -> KeyRef.parse("   ")).isInstanceOf(InvalidKmsArgumentException.class);
        assertThatThrownBy(() -> KeyRef.parse("keys/../etc/passwd")).isInstanceOf(InvalidKmsArgumentException.class);
        assertThatThrownBy(() -> KeyRef.parse("keys/bad key")).isInstanceOf(InvalidKmsArgumentException.class);
        assertThatThrownBy(() -> KeyRef.parse("keys/payment-kek/versions/0")).isInstanceOf(InvalidKmsArgumentException.class);
        assertThatThrownBy(() -> KeyRef.parse("keys/payment-kek").withVersion(0))
                .isInstanceOf(InvalidKmsArgumentException.class);
    }

    /**
     * Feature: 金鑰用途與演算法強制匹配 (KeySpec)
     * Scenario: 演算法與用途匹配時建構成功，不匹配時拋出 PurposeMismatchException
     *   Given 合法配對 (ENCRYPT_DECRYPT + AES_256_GCM) 與非法配對 (ENCRYPT_DECRYPT + ED25519)
     *   When 建構 KeySpec
     *   Then 合法配對成功建立，非法配對應拋出 PurposeMismatchException
     */
    @Test
    void shouldEnforceKeyPurposeAndAlgorithmCompatibility() {
        KeySpec valid = new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE);
        assertThat(valid.purpose()).isEqualTo(KeyPurpose.ENCRYPT_DECRYPT);
        assertThat(valid.algorithm()).isEqualTo(KeyAlgorithm.AES_256_GCM);

        assertThatThrownBy(() -> new KeySpec(
                KeyPurpose.ENCRYPT_DECRYPT,
                KeyAlgorithm.ED25519,
                ProtectionLevel.SOFTWARE
        )).isInstanceOf(PurposeMismatchException.class);

        assertThatThrownBy(() -> new KeySpec(
                KeyPurpose.ASYMMETRIC_SIGN,
                KeyAlgorithm.HMAC_SHA256,
                ProtectionLevel.SOFTWARE
        )).isInstanceOf(PurposeMismatchException.class);
    }
}
