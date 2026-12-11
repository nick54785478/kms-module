package com.kms.module.presentation.resource.out.key;

/**
 * BYOK 外部金鑰匯入回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param keyRef            正規化邏輯金鑰路徑
 * @param purpose           金鑰用途名稱
 * @param algorithm         金鑰演算法名稱
 * @param importedVersion   本次匯入產生之版本號
 * @param providerId        底層引擎識別
 * @param cachesInvalidated 是否已同步清除本地快取
 */
public record KeyVersionImportedResource(
        String keyRef,
        String purpose,
        String algorithm,
        int importedVersion,
        String providerId,
        boolean cachesInvalidated
) {
}
