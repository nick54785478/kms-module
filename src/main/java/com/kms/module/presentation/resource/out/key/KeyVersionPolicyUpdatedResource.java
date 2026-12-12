package com.kms.module.presentation.resource.out.key;

/**
 * 更新金鑰版本門檻策略回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param keyRef               正規化邏輯金鑰路徑
 * @param latestVersion        目前最新版本號
 * @param minDecryptionVersion 更新後之最低允許解密版本號
 * @param minEncryptionVersion 更新後之最低允許加密版本號
 * @param cachesInvalidated    是否已同步清除本地安全快取
 */
public record KeyVersionPolicyUpdatedResource(
        String keyRef,
        int latestVersion,
        int minDecryptionVersion,
        int minEncryptionVersion,
        boolean cachesInvalidated
) {
}
