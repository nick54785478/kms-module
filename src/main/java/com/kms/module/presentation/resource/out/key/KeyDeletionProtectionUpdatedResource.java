package com.kms.module.presentation.resource.out.key;

/**
 * 更新金鑰刪除保護狀態回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param keyRef            正規化邏輯金鑰路徑
 * @param latestVersion     目前最新版本號
 * @param deletionAllowed   更新後是否允許執行不可逆清除
 * @param cachesInvalidated 是否已同步清除本地安全快取
 */
public record KeyDeletionProtectionUpdatedResource(
        String keyRef,
        int latestVersion,
        boolean deletionAllowed,
        boolean cachesInvalidated
) {
}
