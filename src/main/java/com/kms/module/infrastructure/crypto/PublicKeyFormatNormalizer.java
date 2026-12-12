package com.kms.module.infrastructure.crypto;

import com.kms.module.application.shared.exception.KmsEngineUnavailableException;
import com.kms.module.application.shared.security.KeyAlgorithm;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

/**
 * 非對稱公鑰格式正規化工具（支援 OpenBao 原始 32-byte Ed25519 與標準 X.509 PEM/DER 雙向轉換）。
 *
 * <p>依據 RFC 8410 規範，將 OpenBao 回傳之原始 32-byte Base64 Ed25519 公鑰自動封裝為標準 44-byte
 * X.509 SubjectPublicKeyInfo（SPKI）DER 與 PEM，確保與 JDK {@link KeyFactory}、OpenSSL
 * 及 Nimbus JOSE 100% 無縫互通。
 */
public final class PublicKeyFormatNormalizer {

    /**
     * RFC 8410 Ed25519 SubjectPublicKeyInfo（OID 1.3.101.112）固定 12-byte ASN.1 DER 前綴。
     */
    private static final byte[] ED25519_SPKI_PREFIX = new byte[]{
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    };

    private PublicKeyFormatNormalizer() {
    }

    /**
     * 將底層引擎回傳之公鑰字串（標準 PEM 或 OpenBao 原始 32-byte Base64 Ed25519）正規化為標準 X.509 PEM 與 DER。
     *
     * @param rawPublicKey 底層公鑰文字
     * @param algorithm    非對稱演算法
     * @return 標準化結果 {@link NormalizedPublicKey}
     */
    public static NormalizedPublicKey normalize(String rawPublicKey, KeyAlgorithm algorithm) {
        if (rawPublicKey == null || rawPublicKey.isBlank()) {
            throw new KmsEngineUnavailableException("Provider returned empty public key", null);
        }
        String trimmed = rawPublicKey.trim();
        byte[] der;
        if (trimmed.contains("BEGIN PUBLIC KEY")) {
            String body = trimmed
                    .replace("-----BEGIN PUBLIC KEY-----", "")
                    .replace("-----END PUBLIC KEY-----", "")
                    .replaceAll("\\s+", "");
            der = Base64.getDecoder().decode(body);
        } else if (algorithm == KeyAlgorithm.ED25519) {
            byte[] decoded = Base64.getDecoder().decode(trimmed.replaceAll("\\s+", ""));
            if (decoded.length == 32) {
                der = new byte[ED25519_SPKI_PREFIX.length + decoded.length];
                System.arraycopy(ED25519_SPKI_PREFIX, 0, der, 0, ED25519_SPKI_PREFIX.length);
                System.arraycopy(decoded, 0, der, ED25519_SPKI_PREFIX.length, decoded.length);
            } else if (decoded.length == 44) {
                der = decoded;
            } else {
                throw new KmsEngineUnavailableException(
                        "Unexpected Ed25519 public key byte length: " + decoded.length,
                        null
                );
            }
        } else {
            der = Base64.getDecoder().decode(trimmed.replaceAll("\\s+", ""));
        }

        // 驗證 DER 可合法解析為對應演算法之 JDK PublicKey
        toJcaPublicKey(der, algorithm);

        String pem = toPem(der);
        return new NormalizedPublicKey(pem, der);
    }

    /**
     * 將標準 X.509 SPKI DER 位元組解析為 JDK {@link PublicKey}。
     *
     * @param der       標準 X.509 SPKI DER 位元組
     * @param algorithm 非對稱演算法
     * @return {@link PublicKey}
     */
    public static PublicKey toJcaPublicKey(byte[] der, KeyAlgorithm algorithm) {
        try {
            String jcaAlgo = switch (algorithm) {
                case ED25519 -> "Ed25519";
                case EC_P256_SHA256 -> "EC";
                case RSA_PSS_2048_SHA256, RSA_OAEP_2048_SHA256 -> "RSA";
                default -> throw new KmsEngineUnavailableException("Not an asymmetric algorithm: " + algorithm, null);
            };
            return KeyFactory.getInstance(jcaAlgo).generatePublic(new X509EncodedKeySpec(der));
        } catch (GeneralSecurityException ex) {
            throw new KmsEngineUnavailableException("Failed to parse X.509 public key for " + algorithm, ex);
        }
    }

    /**
     * 將標準 X.509 SPKI DER 位元組格式化為 64 字元換行之標準 PEM 文字。
     *
     * @param der X.509 DER 位元組
     * @return 標準 PEM 文字
     */
    public static String toPem(byte[] der) {
        String b64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der);
        return "-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----";
    }

    /**
     * 正規化後之標準 X.509 公鑰載體。
     *
     * @param pem 標準 PEM 字串
     * @param der 標準 X.509 SPKI DER 位元組
     */
    public record NormalizedPublicKey(String pem, byte[] der) {

        /**
         * 建構期防禦性複製 DER 位元組。
         */
        public NormalizedPublicKey {
            der = Arrays.copyOf(der, der.length);
        }

        /**
         * 回傳 DER 防禦性複本。
         *
         * @return DER 位元組複本
         */
        @Override
        public byte[] der() {
            return Arrays.copyOf(der, der.length);
        }
    }
}
