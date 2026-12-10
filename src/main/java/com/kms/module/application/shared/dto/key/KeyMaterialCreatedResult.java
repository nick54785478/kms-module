package com.kms.module.application.shared.dto.key;

import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.ProtectionLevel;

/**
 * 建立金鑰完成結果 DTO（純資料載體）。
 *
 * @param keyRef          正規化邏輯金鑰路徑
 * @param purpose         鎖定用途
 * @param algorithm       鎖定演算法
 * @param protectionLevel 保護等級
 * @param providerId      底層後端引擎識別
 * @param latestVersion   目前最新版本號（初始為 1）
 * @param deletionAllowed 是否允許刪除
 */
public record KeyMaterialCreatedResult(
        String keyRef,
        KeyPurpose purpose,
        KeyAlgorithm algorithm,
        ProtectionLevel protectionLevel,
        String providerId,
        int latestVersion,
        boolean deletionAllowed
) {
}
