package com.kms.module.presentation.resource.out.key;

/**
 * 更新金鑰版本門檻與刪除保護組態回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param keyRef               正規化邏輯金鑰路徑
 * @param latestVersion        目前最新版本號
 * @param minDecryptionVersion 最低允許解密版本號
 * @param minEncryptionVersion 最低允許加密版本號
 * @param deletionAllowed      是否允許刪除
 * @param cachesInvalidated    是否已同步清除本地快取
 */
public record KeyConfigUpdatedResource(
        String keyRef,
        int latestVersion,
        int minDecryptionVersion,
        int minEncryptionVersion,
        boolean deletionAllowed,
        boolean cachesInvalidated
) {
}
