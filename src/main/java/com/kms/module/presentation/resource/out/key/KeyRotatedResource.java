package com.kms.module.presentation.resource.out.key;

/**
 * 金鑰輪換回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param keyRef               正規化邏輯金鑰路徑
 * @param latestVersion        輪換後最新版本號
 * @param minDecryptionVersion 目前最低允許解密版本號
 * @param cachesInvalidated    是否已同步清除本地快取
 */
public record KeyRotatedResource(
        String keyRef,
        int latestVersion,
        int minDecryptionVersion,
        boolean cachesInvalidated
) {
}
