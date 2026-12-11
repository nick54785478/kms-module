package com.kms.module.presentation.resource.out.key;

/**
 * 不可逆清除金鑰回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param keyRef            已清除之邏輯金鑰路徑
 * @param purged            是否已完成清除
 * @param cachesInvalidated 是否已同步清除本地快取
 */
public record KeyPurgedResource(
        String keyRef,
        boolean purged,
        boolean cachesInvalidated
) {
}
