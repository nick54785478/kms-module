package com.kms.module.application.shared.dto.provider;

import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.ProtectionLevel;

/**
 * 金鑰非機密目錄紀錄載體（純資料載體 DTO，絕不包含任何金鑰明文或私鑰）。
 *
 * <p>供 {@code KeyCatalogRepositoryPort} 讀寫中繼資料目錄使用，不夾帶任何 JPA / ORM 技術相依。
 *
 * @param keyRef               正規化邏輯金鑰路徑（主鍵）
 * @param purpose              金鑰用途
 * @param algorithm            金鑰演算法
 * @param protectionLevel      保護等級
 * @param providerId           所屬底層引擎識別
 * @param latestVersion        目前最新版本號
 * @param minDecryptionVersion 最低允許解密版本號
 * @param minEncryptionVersion 最低允許加密版本號
 * @param minAvailableVersion  最低保留可用版本號
 * @param deletionAllowed      是否允許刪除
 * @param imported             是否為 BYOK 匯入之金鑰
 * @param createdAtMs          建立時間（UTC Epoch 毫秒）
 * @param updatedAtMs          最後更新時間（UTC Epoch 毫秒）
 */
public record KeyCatalogRecord(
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
        boolean imported,
        long createdAtMs,
        long updatedAtMs
) {
}
