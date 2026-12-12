package com.kms.module.presentation.resource.in.mac;

/**
 * HMAC 常數時間驗證請求資源載體（Pure Data Carrier — {@code V + N + Resource}）。
 *
 * @param keyRef     HMAC 金鑰邏輯路徑（建議含版本號如 {@code keys/billing-webhook-hmac/versions/1}）
 * @param dataBase64 Base64 編碼之原始資料
 * @param macBase64  Base64 編碼之 HMAC 標籤
 */
public record VerifyMacResource(
        String keyRef,
        String dataBase64,
        String macBase64
) {
}
