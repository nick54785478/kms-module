package com.kms.module.presentation.resource.in.key;

/**
 * 建立邏輯金鑰請求載體（Presentation Request Resource，純資料載體）。
 *
 * @param keyRef          邏輯金鑰路徑（如 {@code keys/user-pii} 或 Google KMS 完整路徑）
 * @param purpose         金鑰用途（{@code ENCRYPT_DECRYPT} / {@code ASYMMETRIC_SIGN} / {@code ASYMMETRIC_DECRYPT} / {@code MAC}）
 * @param algorithm       金鑰演算法（如 {@code AES_256_GCM}、{@code ED25519}）
 * @param protectionLevel 選填之保護等級（預設 {@code SOFTWARE}）
 * @param deletionAllowed 是否允許日後刪除（預設 {@code false}）
 */
public record CreateKeyMaterialResource(
        String keyRef,
        String purpose,
        String algorithm,
        String protectionLevel,
        Boolean deletionAllowed
) {
}
