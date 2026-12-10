package com.kms.module.presentation.resource.in.key;

/**
 * BYOK 外部自有金鑰匯入請求載體（Presentation Request Resource，純資料載體）。
 *
 * @param keyRef            邏輯金鑰路徑
 * @param purpose           金鑰用途
 * @param algorithm         金鑰演算法
 * @param protectionLevel   選填之保護等級（預設 {@code SOFTWARE}）
 * @param rawMaterialBase64 Base64 編碼之外部原始金鑰材料
 * @param allowRotation     匯入後是否允許後續輪換（預設 {@code false}）
 */
public record ImportKeyVersionResource(
        String keyRef,
        String purpose,
        String algorithm,
        String protectionLevel,
        String rawMaterialBase64,
        Boolean allowRotation
) {
}
