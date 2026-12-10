package com.kms.module.application.shared.dto.key;

/**
 * 裁剪舊金鑰版本完成結果 DTO（純資料載體）。
 *
 * @param keyRef              正規化邏輯金鑰路徑
 * @param minAvailableVersion 裁剪後之最低保留版本號
 * @param latestVersion       目前最新版本號
 * @param cachesInvalidated   是否已同步失效本地快取
 */
public record KeyVersionsTrimmedResult(
        String keyRef,
        int minAvailableVersion,
        int latestVersion,
        boolean cachesInvalidated
) {
}
