package com.kms.module.application.shared.dto.asymmetric;

import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.SecretBytes;

/**
 * 非對稱私鑰解密結果純資料載體（Pure Data Carrier DTO）。
 *
 * <p>呼叫端使用完畢後應立即呼叫 {@code plaintext().close()} 或 {@code plaintext().zeroize()} 清零記憶體。
 *
 * @param plaintext  解密還原後之明文敏感位元組
 * @param keyRef     解密使用之邏輯金鑰路徑
 * @param keyVersion 實際使用之金鑰版本號
 * @param algorithm  解密使用之非對稱演算法
 * @param providerId 執行解密之底層引擎識別名稱
 */
public record AsymmetricDataDecryptedResult(
        SecretBytes plaintext,
        String keyRef,
        int keyVersion,
        KeyAlgorithm algorithm,
        String providerId
) {
}
