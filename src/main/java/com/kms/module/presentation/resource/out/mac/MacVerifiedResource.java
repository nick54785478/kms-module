package com.kms.module.presentation.resource.out.mac;

/**
 * HMAC 驗證回應資源載體（Pure Data Carrier — {@code N + Ved + Resource}）。
 *
 * @param valid      常數時間比對是否通過
 * @param keyRef     邏輯金鑰路徑
 * @param keyVersion 驗證使用之金鑰版本號
 * @param algorithm  HMAC 演算法名稱
 * @param providerId 底層引擎識別名稱
 */
public record MacVerifiedResource(
        boolean valid,
        String keyRef,
        int keyVersion,
        String algorithm,
        String providerId
) {
}
