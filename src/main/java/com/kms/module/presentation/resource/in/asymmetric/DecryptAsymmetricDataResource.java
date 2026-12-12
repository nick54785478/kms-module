package com.kms.module.presentation.resource.in.asymmetric;

/**
 * 非對稱私鑰解密請求資源載體（Pure Data Carrier — {@code V + N + Resource}）。
 *
 * @param keyRef           非對稱解密金鑰邏輯路徑（例如 {@code keys/partner-rsa-decrypt}）
 * @param ciphertextBase64 Base64 編碼之 RSA-OAEP-SHA256 密文
 */
public record DecryptAsymmetricDataResource(
        String keyRef,
        String ciphertextBase64
) {
}
