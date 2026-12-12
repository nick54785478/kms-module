package com.kms.module.presentation.resource.in.asymmetric;

/**
 * 非對稱數位簽章請求資源載體（Pure Data Carrier — {@code V + N + Resource}）。
 *
 * @param keyRef     簽章金鑰邏輯路徑（例如 {@code keys/orders-invoice-sign}）
 * @param dataBase64 Base64 編碼之待簽章資料或預雜湊摘要
 * @param prehashed  選填，是否為預雜湊摘要模式（預設 {@code false}）
 */
public record SignDataResource(
        String keyRef,
        String dataBase64,
        Boolean prehashed
) {
}
