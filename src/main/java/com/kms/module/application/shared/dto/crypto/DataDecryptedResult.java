package com.kms.module.application.shared.dto.crypto;

import com.kms.module.application.shared.security.SecretBytes;

/**
 * 對稱解密結果純資料載體（Pure Data Carrier DTO）。
 *
 * <p>呼叫端使用完畢後應立即呼叫 {@code plaintext().close()} 或 {@code plaintext().zeroize()} 抹除記憶體。
 *
 * @param plaintext  解密還原後之明文敏感位元組
 * @param keyRef     密文所屬邏輯金鑰路徑
 * @param keyVersion 實際執行解密之金鑰版本號
 * @param providerId 執行解密之底層引擎識別名稱
 */
public record DataDecryptedResult(
        SecretBytes plaintext,
        String keyRef,
        int keyVersion,
        String providerId
) {
}
