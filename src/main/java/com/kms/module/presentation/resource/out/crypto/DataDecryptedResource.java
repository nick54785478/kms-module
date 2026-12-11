package com.kms.module.presentation.resource.out.crypto;

/**
 * 對稱解密回應資源載體（Pure Data Carrier — {@code N + Ved + Resource}）。
 *
 * @param plaintextBase64 Base64 編碼之還原明文
 * @param keyRef          密文所屬邏輯金鑰路徑
 * @param keyVersion      實際執行解密之金鑰版本號
 * @param providerId      執行解密之底層引擎識別名稱
 */
public record DataDecryptedResource(
        String plaintextBase64,
        String keyRef,
        int keyVersion,
        String providerId
) {
}
