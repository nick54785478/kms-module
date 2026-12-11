package com.kms.module.presentation.resource.in.crypto;

import java.util.Map;

/**
 * 直接對稱加密請求資源載體（Pure Data Carrier — {@code V + N + Resource}）。
 *
 * @param keyRef          目標對稱金鑰邏輯路徑（例如 {@code keys/orders-payment-kek}）
 * @param plaintextBase64 Base64 編碼之待加密明文（解碼後不得超過 64 KiB）
 * @param aad             選填之 AEAD 額外認證上下文鍵值對（可為 {@code null} 或空集合）
 */
public record EncryptDataResource(
        String keyRef,
        String plaintextBase64,
        Map<String, String> aad
) {
}
