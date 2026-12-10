package com.kms.module.application.shared.security;

/**
 * KMS 允許之現代安全演算法白名單列舉。
 *
 * <p>每個演算法均明確綁定單一合法 {@link KeyPurpose} 與預期對稱／HMAC 材料位元組長度（非對稱演算法為 0）。
 */
public enum KeyAlgorithm {

    /**
     * AES-256-GCM 認證加密（對齊 OpenBao {@code aes256-gcm96}）。
     */
    AES_256_GCM(KeyPurpose.ENCRYPT_DECRYPT, 32),

    /**
     * ChaCha20-Poly1305 認證加密（對齊 OpenBao {@code chacha20-poly1305}）。
     */
    CHACHA20_POLY1305(KeyPurpose.ENCRYPT_DECRYPT, 32),

    /**
     * Ed25519 數位簽章（對齊 OpenBao {@code ed25519}）。
     */
    ED25519(KeyPurpose.ASYMMETRIC_SIGN, 0),

    /**
     * ECDSA P-256 + SHA-256 數位簽章（對齊 OpenBao {@code ecdsa-p256}）。
     */
    EC_P256_SHA256(KeyPurpose.ASYMMETRIC_SIGN, 0),

    /**
     * RSA-2048 PSS + SHA-256 數位簽章（對齊 OpenBao {@code rsa-2048}）。
     */
    RSA_PSS_2048_SHA256(KeyPurpose.ASYMMETRIC_SIGN, 0),

    /**
     * RSA-2048 OAEP + SHA-256 非對稱解密（對齊 OpenBao {@code rsa-2048}）。
     */
    RSA_OAEP_2048_SHA256(KeyPurpose.ASYMMETRIC_DECRYPT, 0),

    /**
     * HMAC-SHA256 訊息驗證碼。
     */
    HMAC_SHA256(KeyPurpose.MAC, 32),

    /**
     * HMAC-SHA512 訊息驗證碼。
     */
    HMAC_SHA512(KeyPurpose.MAC, 64);

    private final KeyPurpose supportedPurpose;
    private final int symmetricKeyBytes;

    KeyAlgorithm(KeyPurpose supportedPurpose, int symmetricKeyBytes) {
        this.supportedPurpose = supportedPurpose;
        this.symmetricKeyBytes = symmetricKeyBytes;
    }

    /**
     * 取得此演算法唯一允許之 {@link KeyPurpose}。
     *
     * @return 對應之金鑰用途
     */
    public KeyPurpose supportedPurpose() {
        return supportedPurpose;
    }

    /**
     * 取得對稱或 HMAC 金鑰之標準位元組長度（非對稱演算法回傳 0）。
     *
     * @return 標準金鑰位元組長度
     */
    public int symmetricKeyBytes() {
        return symmetricKeyBytes;
    }

    /**
     * 檢查此演算法是否為非對稱演算法。
     *
     * @return 若為非對稱演算法回傳 {@code true}
     */
    public boolean isAsymmetric() {
        return supportedPurpose == KeyPurpose.ASYMMETRIC_SIGN
                || supportedPurpose == KeyPurpose.ASYMMETRIC_DECRYPT;
    }
}
