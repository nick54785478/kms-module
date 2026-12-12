package com.kms.module.application.shared.dto.asymmetric;

import com.kms.module.application.shared.security.KeyAlgorithm;

/**
 * 數位簽章驗證結果純資料載體（Pure Data Carrier DTO）。
 *
 * @param valid             簽章是否有效（{@code true} 通過、{@code false} 不符或遭竄改）
 * @param keyRef            驗章使用之邏輯金鑰路徑
 * @param keyVersion        驗章使用之金鑰版本號
 * @param algorithm         驗章使用之演算法
 * @param providerId        公鑰來源引擎識別名稱
 * @param publicKeyCacheHit 本次驗章是否命中本地 Caffeine 公鑰快取（免打遠端 OpenBao）
 */
public record SignatureVerifiedResult(
        boolean valid,
        String keyRef,
        int keyVersion,
        KeyAlgorithm algorithm,
        String providerId,
        boolean publicKeyCacheHit
) {
}
