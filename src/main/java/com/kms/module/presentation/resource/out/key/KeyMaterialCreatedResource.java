package com.kms.module.presentation.resource.out.key;

/**
 * 建立邏輯金鑰回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param keyRef          正規化邏輯金鑰路徑
 * @param purpose         金鑰用途名稱
 * @param algorithm       金鑰演算法名稱
 * @param protectionLevel 保護等級名稱
 * @param providerId      底層引擎識別
 * @param latestVersion   最新版本號
 * @param deletionAllowed 是否允許刪除
 */
public record KeyMaterialCreatedResource(
        String keyRef,
        String purpose,
        String algorithm,
        String protectionLevel,
        String providerId,
        int latestVersion,
        boolean deletionAllowed
) {
}
