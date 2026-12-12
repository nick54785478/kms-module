package com.kms.module.presentation.resource.out.routing;

/**
 * 跨後端密文遷移回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param encodedCiphertext  遷移後於目標引擎重新封裝之 {@code kms:v1:...} 標準密文
 * @param ciphertextMode     密文類型（{@code SYMMETRIC} 或 {@code ENVELOPE}）
 * @param sourceProviderId   來源引擎識別
 * @param targetProviderId   目標引擎識別
 * @param sourceKeyRef       來源金鑰路徑
 * @param targetKeyRef       目標金鑰路徑
 * @param previousKeyVersion 來源版本號
 * @param newKeyVersion      目標版本號
 * @param plaintextExposed   是否曾於受控記憶體解開明文重封（結束後已立即清零）
 */
public record CiphertextMigratedResource(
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
