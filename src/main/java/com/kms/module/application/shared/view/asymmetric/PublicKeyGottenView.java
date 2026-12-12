package com.kms.module.application.shared.view.asymmetric;

import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import java.util.Arrays;

/**
 * 非對稱公鑰查詢投影視圖（CQRS Read Projection — {@code N + Gotten + View}）。
 *
 * @param keyRef     正規化邏輯金鑰路徑
 * @param keyVersion 公鑰所屬版本號
 * @param algorithm  非對稱金鑰演算法
 * @param purpose    金鑰鎖定用途（{@code ASYMMETRIC_SIGN} 或 {@code ASYMMETRIC_DECRYPT}）
 * @param pem        標準 X.509 SubjectPublicKeyInfo PEM 字串（可直接交由 OpenSSL / Nimbus JOSE 使用）
 * @param der        標準 X.509 SubjectPublicKeyInfo DER 位元組
 * @param providerId 底層引擎識別名稱
 * @param cacheHit   本次查詢是否命中本地 Caffeine 公鑰快取
 */
public record PublicKeyGottenView(
        String keyRef,
        int keyVersion,
        KeyAlgorithm algorithm,
        KeyPurpose purpose,
        String pem,
        byte[] der,
        String providerId,
        boolean cacheHit
) {

    /**
     * 建構期對 DER 位元組建立防禦性複本。
     */
    public PublicKeyGottenView {
        der = (der == null) ? new byte[0] : Arrays.copyOf(der, der.length);
    }

    /**
     * 回傳 X.509 DER 位元組防禦性複本。
     *
     * @return DER 位元組複本
     */
    @Override
    public byte[] der() {
        return Arrays.copyOf(der, der.length);
    }
}
