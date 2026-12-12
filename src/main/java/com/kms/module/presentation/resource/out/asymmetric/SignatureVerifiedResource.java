package com.kms.module.presentation.resource.out.asymmetric;

/**
 * 數位簽章驗證回應資源載體（Pure Data Carrier — {@code N + Ved + Resource}）。
 *
 * @param valid             簽章是否有效
 * @param keyRef            驗章使用之金鑰邏輯路徑
 * @param keyVersion        驗章使用之金鑰版本號
 * @param algorithm         驗章使用之演算法名稱
 * @param providerId        底層引擎識別名稱
 * @param publicKeyCacheHit 本次驗章是否命中本地 Caffeine 公鑰快取
 */
public record SignatureVerifiedResource(
        boolean valid,
        String keyRef,
        int keyVersion,
        String algorithm,
        String providerId,
        boolean publicKeyCacheHit
) {
}
