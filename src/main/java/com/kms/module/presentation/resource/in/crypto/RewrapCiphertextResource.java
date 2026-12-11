package com.kms.module.presentation.resource.in.crypto;

import java.util.Map;

/**
 * 密文無明文重加密／版本升級請求資源載體（Pure Data Carrier — {@code V + N + Resource}）。
 *
 * @param encodedCiphertext 既有之 {@code kms:v1:...} 標準密文字串
 * @param targetKeyRef      選填之目標邏輯金鑰路徑（省略或與原金鑰相同則走零明文版本升級）
 * @param aad               AEAD 認證上下文（須與加密時完全一致）
 */
public record RewrapCiphertextResource(
        String encodedCiphertext,
        String targetKeyRef,
        Map<String, String> aad
) {
}
