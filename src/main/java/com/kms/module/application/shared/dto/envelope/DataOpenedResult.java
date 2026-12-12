package com.kms.module.application.shared.dto.envelope;

import com.kms.module.application.shared.security.SecretBytes;

/**
 * 單筆信封解密結果純資料載體（Pure Data Carrier DTO）。
 *
 * <p>呼叫端使用完畢後應立即呼叫 {@code plaintext().close()} 或 {@code plaintext().zeroize()} 清零記憶體。
 *
 * @param plaintext  解密還原後之明文敏感位元組
 * @param keyRef     外層 KEK 邏輯金鑰路徑
 * @param keyVersion 解開 DEK 時使用之 KEK 版本號
 * @param providerId 提供 KEK 保護之底層引擎識別名稱
 */
public record DataOpenedResult(
        SecretBytes plaintext,
        String keyRef,
        int keyVersion,
        String providerId
) {
}
