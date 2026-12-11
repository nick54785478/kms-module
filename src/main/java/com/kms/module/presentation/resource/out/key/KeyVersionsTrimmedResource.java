package com.kms.module.presentation.resource.out.key;

/**
 * 裁剪舊版本金鑰材料回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param keyRef              正規化邏輯金鑰路徑
 * @param minAvailableVersion 裁剪後最低保留版本號
 * @param latestVersion       目前最新版本號
 * @param cachesInvalidated   是否已同步清除本地快取
 */
public record KeyVersionsTrimmedResource(
        String keyRef,
        int minAvailableVersion,
        int latestVersion,
        boolean cachesInvalidated
) {
}
