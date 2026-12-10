package com.kms.module.presentation.resource.in.key;

/**
 * 調整金鑰版本門檻與刪除保護組態請求載體（Presentation Request Resource，純資料載體）。
 *
 * @param keyRef               邏輯金鑰路徑
 * @param minDecryptionVersion 選填：最低允許解密版本號
 * @param minEncryptionVersion 選填：最低允許加密版本號
 * @param deletionAllowed      選填：是否允許刪除
 */
public record UpdateKeyConfigResource(
        String keyRef,
        Integer minDecryptionVersion,
        Integer minEncryptionVersion,
        Boolean deletionAllowed
) {
}
