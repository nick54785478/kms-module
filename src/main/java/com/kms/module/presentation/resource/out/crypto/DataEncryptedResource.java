package com.kms.module.presentation.resource.out.crypto;

/**
 * 對稱加密回應資源載體（Pure Data Carrier — {@code N + Ved + Resource}）。
 *
 * @param encodedCiphertext 廠商無關之 {@code kms:v1:...} 標準密文字串
 * @param keyRef            實際使用之邏輯金鑰路徑
 * @param keyVersion        實際使用之金鑰版本號
 * @param providerId        執行加密之底層引擎識別名稱
 */
public record DataEncryptedResource(
        String encodedCiphertext,
        String keyRef,
        int keyVersion,
        String providerId
) {
}
