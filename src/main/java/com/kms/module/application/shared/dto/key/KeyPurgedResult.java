package com.kms.module.application.shared.dto.key;

/**
 * 不可逆清除金鑰完成結果 DTO（純資料載體）。
 *
 * @param keyRef            已清除之邏輯金鑰路徑
 * @param purged            是否已完成不可逆清除
 * @param cachesInvalidated 是否已同步失效本地快取
 */
public record KeyPurgedResult(
        String keyRef,
        boolean purged,
        boolean cachesInvalidated
) {
}
