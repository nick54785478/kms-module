package com.kms.module.presentation.resource.in.key;

/**
 * 調整金鑰最低解密／加密版本門檻策略請求載體（Presentation Request Resource，純資料載體）。
 *
 * @param keyRef               邏輯金鑰路徑
 * @param minDecryptionVersion 選填：最低允許解密版本號（須 {@code >= 1}）
 * @param minEncryptionVersion 選填：最低允許加密版本號（須 {@code >= 0}）
 */
public record UpdateKeyVersionPolicyResource(
        String keyRef,
        Integer minDecryptionVersion,
        Integer minEncryptionVersion
) {
}
