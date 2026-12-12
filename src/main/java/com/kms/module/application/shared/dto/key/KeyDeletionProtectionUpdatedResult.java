package com.kms.module.application.shared.dto.key;

/**
 * 更新金鑰刪除保護狀態結果 DTO（純資料載體）。
 *
 * @param keyRef            正規化邏輯金鑰路徑
 * @param latestVersion     目前最新版本號
 * @param deletionAllowed   更新後是否允許執行不可逆清除
 * @param cachesInvalidated 是否已同步失效本地快取
 */
public record KeyDeletionProtectionUpdatedResult(
        String keyRef,
        int latestVersion,
        boolean deletionAllowed,
        boolean cachesInvalidated
) {
}
