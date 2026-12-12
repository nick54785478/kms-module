package com.kms.module.application.shared.dto.mac;

import com.kms.module.application.shared.security.KeyAlgorithm;

/**
 * HMAC 驗證結果純資料載體（Pure Data Carrier DTO）。
 *
 * @param valid      常數時間比對是否通過
 * @param keyRef     邏輯金鑰路徑
 * @param keyVersion 實際驗證之金鑰版本號
 * @param algorithm  HMAC 演算法
 * @param providerId 底層引擎識別名稱
 */
public record MacVerifiedResult(
        boolean valid,
        String keyRef,
        int keyVersion,
        KeyAlgorithm algorithm,
        String providerId
) {
}
