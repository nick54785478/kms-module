package com.kms.module.presentation.resource.out.envelope;

/**
 * 單筆信封加密回應資源載體（Pure Data Carrier — {@code N + Ved + Resource}）。
 *
 * @param encodedCiphertext 廠商無關之 {@code kms:v1:...} 信封密文字串
 * @param keyRef            外層 KEK 邏輯金鑰路徑
 * @param keyVersion        包裹 DEK 之 KEK 版本號
 * @param providerId        底層引擎識別名稱
 * @param dekCacheHit       本次加密是否命中本地 Caffeine DEK 三維安全快取
 */
public record DataSealedResource(
        String encodedCiphertext,
        String keyRef,
        int keyVersion,
        String providerId,
        boolean dekCacheHit
) {
}
