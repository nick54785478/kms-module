package com.kms.module.application.shared.dto.provider;

import com.kms.module.application.shared.security.KeyAlgorithm;

/**
 * 底層引擎 HMAC 驗證回應純資料載體（Pure Data Carrier）。
 *
 * @param valid      常數時間驗證是否通過
 * @param keyVersion 實際驗證之金鑰版本號
 * @param algorithm  HMAC 演算法
 * @param providerId 底層引擎識別名稱
 */
public record MacVerifyProviderResult(
        boolean valid,
        int keyVersion,
        KeyAlgorithm algorithm,
        String providerId
) {
}
