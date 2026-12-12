package com.kms.module.presentation.resource.in.routing;

import java.util.Map;

/**
 * 跨後端密文零停機遷移請求載體（Presentation Request Resource，純資料載體）。
 *
 * @param encodedCiphertext 既有之 {@code kms:v1:...} 標準密文（對稱直接密文或單筆信封密文）
 * @param targetProviderId  選填：目標後端引擎識別（省略則預設遷移至目前主力寫入引擎）
 * @param targetKeyRef      選填：目標邏輯金鑰路徑（省略則沿用原密文金鑰路徑）
 * @param aad               AEAD 認證上下文（須與原加密時完全一致）
 */
public record MigrateCiphertextBackendResource(
        String encodedCiphertext,
        String targetProviderId,
        String targetKeyRef,
        Map<String, String> aad
) {
}
