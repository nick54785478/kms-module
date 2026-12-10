package com.kms.module.application.shared.dto.key;

/**
 * 金鑰輪換完成結果 DTO（純資料載體）。
 *
 * @param keyRef               正規化邏輯金鑰路徑
 * @param latestVersion        輪換後之最新主要版本號
 * @param minDecryptionVersion 目前最低允許解密版本號
 * @param cachesInvalidated    是否已同步失效該金鑰之本地 DEK / 公鑰快取
 */
public record KeyRotatedResult(
        String keyRef,
        int latestVersion,
        int minDecryptionVersion,
        boolean cachesInvalidated
) {
}
