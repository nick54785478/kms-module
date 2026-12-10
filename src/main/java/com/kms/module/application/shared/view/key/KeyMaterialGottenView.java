package com.kms.module.application.shared.view.key;

import com.kms.module.application.shared.dto.key.KeyVersionInfo;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.ProtectionLevel;
import java.util.List;

/**
 * 查詢單一邏輯金鑰詳細資訊之唯讀投影視圖（CQRS Read Projection View）。
 *
 * @param keyRef               正規化邏輯金鑰路徑
 * @param purpose              金鑰用途
 * @param algorithm            金鑰演算法
 * @param protectionLevel      保護等級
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
public record KeyMaterialGottenView(
        String keyRef,
        KeyPurpose purpose,
        KeyAlgorithm algorithm,
        ProtectionLevel protectionLevel,
        String providerId,
        int latestVersion,
        int minDecryptionVersion,
        int minEncryptionVersion,
        int minAvailableVersion,
        boolean deletionAllowed,
        boolean exportable,
        boolean imported,
        List<KeyVersionInfo> versions
) {
}
