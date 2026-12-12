package com.kms.module.presentation.resource.in.asymmetric;

/**
 * 非對稱數位簽章驗證請求資源載體（Pure Data Carrier — {@code V + N + Resource}）。
 *
 * @param keyRef          驗證用金鑰邏輯路徑（建議附帶版本號如 {@code keys/orders-invoice-sign/versions/1}）
 * @param dataBase64      Base64 編碼之原始資料或預雜湊摘要
 * @param signatureBase64 Base64 編碼之數位簽章
 * @param prehashed       選填，是否為預雜湊摘要模式（預設 {@code false}）
 */
public record VerifySignatureResource(
        String keyRef,
        String dataBase64,
        String signatureBase64,
        Boolean prehashed
) {
}
