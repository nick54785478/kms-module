package com.kms.module.application.shared.dto.envelope;

/**
 * 單筆信封加密結果純資料載體（Pure Data Carrier DTO）。
 *
 * @param encodedCiphertext 廠商無關之 {@code kms:v1:...} 信封密文字串
 * @param keyRef            外層 KEK 邏輯金鑰路徑
 * @param keyVersion        包裹 DEK 所使用之 KEK 版本號
 * @param providerId        提供 KEK 保護之底層引擎識別名稱
 * @param dekCacheHit       本次加密是否命中本地 Caffeine DEK 三維安全快取
 */
public record DataSealedResult(
        String encodedCiphertext,
        String keyRef,
        int keyVersion,
        String providerId,
        boolean dekCacheHit
) {
}
