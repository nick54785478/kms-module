package com.kms.module.infrastructure.openbao.mapper;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import java.util.Objects;

/**
 * {@link KeyRef} 與 OpenBao Transit 金鑰名稱及演算法之雙向映射器。
 *
 * <p>OpenBao Transit API 之路徑名稱不允許包含斜線 {@code /}，因此本映射器以確定性規則
 * 將 {@code /} 雙向編碼為 {@code __}，確保與 Google KMS 風格路徑 100% 雙向可逆。
 */
public class OpenBaoKeyNameMapper {

    private static final String SLASH_TOKEN = "__";

    /**
     * 將 {@link KeyRef} 轉為合法的 OpenBao Transit Key Name。
     *
     * @param keyRef 邏輯金鑰路徑
     * @return OpenBao Transit 金鑰名稱
     */
    public String toOpenBaoKeyName(KeyRef keyRef) {
        Objects.requireNonNull(keyRef, "keyRef must not be null");
        String canonical = keyRef.canonicalKeyPath();
        if (canonical.contains(SLASH_TOKEN)) {
            throw new InvalidKmsArgumentException("keyRef segment must not contain reserved sequence '__'");
        }
        return canonical.replace("/", SLASH_TOKEN);
    }

    /**
     * 將 OpenBao Transit Key Name 還原為標準邏輯金鑰路徑字串。
     *
     * @param openBaoKeyName OpenBao Transit 金鑰名稱
     * @return 還原後之路徑字串
     */
    public String fromOpenBaoKeyName(String openBaoKeyName) {
        Objects.requireNonNull(openBaoKeyName, "openBaoKeyName must not be null");
        return openBaoKeyName.replace(SLASH_TOKEN, "/");
    }

    /**
     * 將 {@link KeyAlgorithm} 映射為 OpenBao Transit {@code type} 字串。
     *
     * @param algorithm 標準演算法列舉
     * @return OpenBao Transit {@code type}
     */
    public String toOpenBaoKeyType(KeyAlgorithm algorithm) {
        Objects.requireNonNull(algorithm, "algorithm must not be null");
        return switch (algorithm) {
            case AES_256_GCM -> "aes256-gcm96";
            case CHACHA20_POLY1305 -> "chacha20-poly1305";
            case ED25519 -> "ed25519";
            case EC_P256_SHA256 -> "ecdsa-p256";
            case RSA_PSS_2048_SHA256, RSA_OAEP_2048_SHA256 -> "rsa-2048";
            case HMAC_SHA256, HMAC_SHA512 -> "hmac";
        };
    }

    /**
     * 將 OpenBao Transit {@code type} 還原為對應之預設 {@link KeyAlgorithm}。
     *
     * @param openBaoType OpenBao 回傳之金鑰類型字串
     * @return 對應之 {@link KeyAlgorithm}
     */
    public KeyAlgorithm fromOpenBaoKeyType(String openBaoType) {
        if (openBaoType == null) {
            return KeyAlgorithm.AES_256_GCM;
        }
        return switch (openBaoType.toLowerCase()) {
            case "aes256-gcm96" -> KeyAlgorithm.AES_256_GCM;
            case "chacha20-poly1305" -> KeyAlgorithm.CHACHA20_POLY1305;
            case "ed25519" -> KeyAlgorithm.ED25519;
            case "ecdsa-p256" -> KeyAlgorithm.EC_P256_SHA256;
            case "rsa-2048" -> KeyAlgorithm.RSA_PSS_2048_SHA256;
            case "hmac" -> KeyAlgorithm.HMAC_SHA256;
            default -> KeyAlgorithm.AES_256_GCM;
        };
    }

    /**
     * 依演算法推導對應之 {@link KeyPurpose}。
     *
     * @param algorithm 演算法列舉
     * @return 金鑰用途
     */
    public KeyPurpose derivePurpose(KeyAlgorithm algorithm) {
        return algorithm.supportedPurpose();
    }
}
