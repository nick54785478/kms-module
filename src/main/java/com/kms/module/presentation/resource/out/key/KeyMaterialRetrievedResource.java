package com.kms.module.presentation.resource.out.key;

import java.util.List;

/**
 * 查詢單一邏輯金鑰詳細資訊回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param keyRef               正規化邏輯金鑰路徑
 * @param purpose              金鑰用途名稱
 * @param algorithm            金鑰演算法名稱
 * @param protectionLevel      保護等級名稱
 * @param providerId           底層引擎識別
 * @param latestVersion        目前最新版本號
 * @param minDecryptionVersion 最低允許解密版本號
 * @param minEncryptionVersion 最低允許加密版本號
 * @param minAvailableVersion  最低保留可用版本號
 * @param deletionAllowed      是否允許刪除
 * @param exportable           是否允許匯出
 * @param imported             是否為 BYOK 匯入之金鑰
 * @param versions             各版本中繼資料清單
 */
public record KeyMaterialRetrievedResource(
        String keyRef,
        String purpose,
        String algorithm,
        String protectionLevel,
        String providerId,
        int latestVersion,
        int minDecryptionVersion,
        int minEncryptionVersion,
        int minAvailableVersion,
        boolean deletionAllowed,
        boolean exportable,
        boolean imported,
        List<KeyVersionRetrievedResource> versions
) {
}
