package com.kms.module.presentation.resource.out.asymmetric;

/**
 * 非對稱公鑰匯出回應資源載體（Pure Data Carrier — {@code N + Ved + Resource}）。
 *
 * @param keyRef     邏輯金鑰路徑
 * @param keyVersion 公鑰所屬版本號
 * @param algorithm  非對稱演算法名稱
 * @param purpose    金鑰鎖定用途
 * @param pem        標準 X.509 SPKI PEM 字串
 * @param derBase64  Base64 編碼之標準 X.509 SPKI DER 位元組
 * @param providerId 底層引擎識別名稱
 * @param cacheHit   是否命中本地 Caffeine 公鑰快取
 */
public record PublicKeyRetrievedResource(
        String keyRef,
        int keyVersion,
        String algorithm,
        String purpose,
        String pem,
        String derBase64,
        String providerId,
        boolean cacheHit
) {
}
