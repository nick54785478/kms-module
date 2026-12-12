package com.kms.module.presentation.resource.in.key;

/**
 * 調整金鑰刪除保護開關請求載體（Presentation Request Resource，純資料載體）。
 *
 * @param keyRef          邏輯金鑰路徑
 * @param deletionAllowed 必填：是否允許後續執行不可逆清除（{@code true} 解鎖，{@code false} 上鎖保護）
 */
public record UpdateKeyDeletionProtectionResource(
        String keyRef,
        Boolean deletionAllowed
) {
}
