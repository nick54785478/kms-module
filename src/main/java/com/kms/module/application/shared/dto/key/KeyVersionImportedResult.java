package com.kms.module.application.shared.dto.key;

import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;

/**
 * BYOK 外部金鑰匯入完成結果 DTO（純資料載體）。
 *
 * @param keyRef            正規化邏輯金鑰路徑
 * @param purpose           金鑰用途
 * @param algorithm         金鑰演算法
 * @param importedVersion   本次匯入產生之版本號
 * @param providerId        底層後端引擎識別
 * @param cachesInvalidated 是否已同步失效本地快取
 */
public record KeyVersionImportedResult(
        String keyRef,
        KeyPurpose purpose,
        KeyAlgorithm algorithm,
        int importedVersion,
        String providerId,
        boolean cachesInvalidated
) {
}
