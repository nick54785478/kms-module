package com.kms.module.presentation.resource.in.envelope;

import java.util.Map;

/**
 * 單筆信封加密請求資源載體（Pure Data Carrier — {@code V + N + Resource}）。
 *
 * @param keyRef          外層 KEK 邏輯金鑰路徑（例如 {@code keys/orders-payment-kek}）
 * @param plaintextBase64 Base64 編碼之待加密明文（支援空字串代表 0-byte 空明文，亦支援多 MB 資料）
 * @param aad             選填之業務 AEAD 額外認證上下文
 */
public record SealDataResource(
        String keyRef,
        String plaintextBase64,
        Map<String, String> aad
) {
}
