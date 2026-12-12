package com.kms.module.presentation.resource.out.asymmetric;

/**
 * 數位簽章回應資源載體（Pure Data Carrier — {@code N + Ved + Resource}）。
 *
 * @param signatureBase64 Base64 編碼之數位簽章
 * @param keyRef          簽章金鑰邏輯路徑
 * @param keyVersion      實際簽章之金鑰版本號
 * @param algorithm       簽章演算法名稱
 * @param providerId      底層引擎識別名稱
 */
public record DataSignedResource(
        String signatureBase64,
        String keyRef,
        int keyVersion,
        String algorithm,
        String providerId
) {
}
