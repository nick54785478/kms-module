package com.kms.module.application.shared.dto.crypto;

/**
 * 密文重加密／版本升級結果純資料載體（Pure Data Carrier DTO）。
 *
 * @param encodedCiphertext  升級後之新 {@code kms:v1:...} 標準密文字串
 * @param keyRef             目標邏輯金鑰路徑
 * @param previousKeyVersion 升級前之原金鑰版本號
 * @param newKeyVersion      升級後之新金鑰版本號
 * @param providerId         執行重加密之底層引擎識別名稱
 * @param plaintextExposed   是否經過應用程式記憶體短暫還原明文（同金鑰 OpenBao 原生 Rewrap 必為 {@code false}）
 */
public record CiphertextRewrappedResult(
        String encodedCiphertext,
        String keyRef,
        int previousKeyVersion,
        int newKeyVersion,
        String providerId,
        boolean plaintextExposed
) {
}
