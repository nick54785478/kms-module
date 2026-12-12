package com.kms.module.presentation.resource.out.asymmetric;

/**
 * 非對稱私鑰解密回應資源載體（Pure Data Carrier — {@code N + Ved + Resource}）。
 *
 * @param plaintextBase64 Base64 編碼之還原明文
 * @param keyRef          解密使用之金鑰邏輯路徑
 * @param keyVersion      實際使用之金鑰版本號
 * @param algorithm       非對稱解密演算法名稱
 * @param providerId      底層引擎識別名稱
 */
public record AsymmetricDataDecryptedResource(
        String plaintextBase64,
        String keyRef,
        int keyVersion,
        String algorithm,
        String providerId
) {
}
