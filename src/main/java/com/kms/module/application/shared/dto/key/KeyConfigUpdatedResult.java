package com.kms.module.application.shared.dto.key;

/**
 * 更新金鑰版本門檻與刪除保護組態結果 DTO（純資料載體）。
 *
 * @param keyRef               正規化邏輯金鑰路徑
 * @param latestVersion        目前最新版本號
 * @param minDecryptionVersion 更新後之最低允許解密版本號
 * @param minEncryptionVersion 更新後之最低允許加密版本號
 * @param deletionAllowed      更新後是否允許刪除
 * @param cachesInvalidated    是否已同步失效本地快取
 */
public record KeyConfigUpdatedResult(
        String keyRef,
        int latestVersion,
        int minDecryptionVersion,
        int minEncryptionVersion,
        boolean deletionAllowed,
        boolean cachesInvalidated
) {
}
