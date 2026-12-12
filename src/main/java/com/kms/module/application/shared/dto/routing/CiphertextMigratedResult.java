package com.kms.module.application.shared.dto.routing;

/**
 * 跨後端密文遷移結果 DTO（純資料載體）。
 *
 * @param encodedCiphertext  遷移後於目標引擎重新封裝之 {@code kms:v1:...} 標準密文
 * @param ciphertextMode     密文類型（{@code SYMMETRIC} 或 {@code ENVELOPE}）
 * @param sourceProviderId   原密文所屬來源引擎識別
 * @param targetProviderId   遷移後目標引擎識別
 * @param sourceKeyRef       原密文邏輯金鑰路徑
 * @param targetKeyRef       目標邏輯金鑰路徑
 * @param previousKeyVersion 來源金鑰版本號
 * @param newKeyVersion      目標金鑰版本號
 * @param plaintextExposed   遷移過程是否曾於受控記憶體短暫解開明文（跨引擎／信封遷移為 {@code true} 且已立即清零）
 */
public record CiphertextMigratedResult(
        String encodedCiphertext,
        String ciphertextMode,
        String sourceProviderId,
        String targetProviderId,
        String sourceKeyRef,
        String targetKeyRef,
        int previousKeyVersion,
        int newKeyVersion,
        boolean plaintextExposed
) {
}
