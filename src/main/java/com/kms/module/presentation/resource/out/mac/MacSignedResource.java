package com.kms.module.presentation.resource.out.mac;

/**
 * HMAC 計算回應資源載體（Pure Data Carrier — {@code N + Ved + Resource}）。
 *
 * @param macBase64  Base64 編碼之 HMAC 標籤
 * @param keyRef     邏輯金鑰路徑
 * @param keyVersion 實際使用之金鑰版本號
 * @param algorithm  HMAC 演算法名稱
 * @param providerId 底層引擎識別名稱
 */
public record MacSignedResource(
        String macBase64,
        String keyRef,
        int keyVersion,
        String algorithm,
        String providerId
) {
}
