package com.kms.module.application.shared.dto.provider;

import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.SecretBytes;

/**
 * 底層引擎非對稱私鑰解密回應純資料載體（Pure Data Carrier）。
 *
 * @param plaintext  還原後之明文敏感位元組
 * @param keyVersion 實際使用之金鑰版本號
 * @param algorithm  非對稱解密演算法
 * @param providerId 底層引擎識別名稱
 */
public record AsymmetricDecryptProviderResult(
        SecretBytes plaintext,
        int keyVersion,
        KeyAlgorithm algorithm,
        String providerId
) {
}
