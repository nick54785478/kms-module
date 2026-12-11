package com.kms.module.application.shared.dto.crypto;

/**
 * 對稱加密結果純資料載體（Pure Data Carrier DTO）。
 *
 * @param encodedCiphertext 廠商無關之 {@code kms:v1:...} 標準密文字串
 * @param keyRef            實際使用之正規化邏輯金鑰路徑
 * @param keyVersion        實際使用之金鑰版本號
 * @param providerId        執行加密之底層引擎識別名稱
 */
public record DataEncryptedResult(
        String encodedCiphertext,
        String keyRef,
        int keyVersion,
        String providerId
) {
}
