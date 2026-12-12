package com.kms.module.presentation.resource.in.mac;

/**
 * HMAC 計算請求資源載體（Pure Data Carrier — {@code V + N + Resource}）。
 *
 * @param keyRef     HMAC 金鑰邏輯路徑（例如 {@code keys/billing-webhook-hmac}）
 * @param dataBase64 Base64 編碼之待簽章資料
 */
public record SignMacResource(
        String keyRef,
        String dataBase64
) {
}
