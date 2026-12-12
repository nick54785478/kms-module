package com.kms.module.presentation.resource.out.envelope;

/**
 * 單筆信封解密回應資源載體（Pure Data Carrier — {@code N + Ved + Resource}）。
 *
 * @param plaintextBase64 Base64 編碼之還原明文
 * @param keyRef          外層 KEK 邏輯金鑰路徑
 * @param keyVersion      解開 DEK 時使用之 KEK 版本號
 * @param providerId      底層引擎識別名稱
 */
public record DataOpenedResource(
        String plaintextBase64,
        String keyRef,
        int keyVersion,
        String providerId
) {
}
