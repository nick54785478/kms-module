package com.kms.module.application.shared.dto.provider;

import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import java.util.Arrays;

/**
 * 底層引擎非對稱公鑰查詢回應純資料載體（Pure Data Carrier）。
 *
 * @param keyVersion 公鑰所屬金鑰版本號
 * @param algorithm  非對稱演算法
 * @param purpose    金鑰鎖定用途
 * @param pem        標準 X.509 SPKI PEM 字串
 * @param der        標準 X.509 SPKI DER 位元組
 * @param providerId 底層引擎識別名稱
 */
public record AsymmetricPublicKeyProviderResult(
        int keyVersion,
        KeyAlgorithm algorithm,
        KeyPurpose purpose,
        String pem,
        byte[] der,
        String providerId
) {

    /**
     * 建構期對 DER 位元組建立防禦性複本。
     */
    public AsymmetricPublicKeyProviderResult {
        der = (der == null) ? new byte[0] : Arrays.copyOf(der, der.length);
    }

    /**
     * 回傳 DER 位元組防禦性複本。
     *
     * @return DER 位元組複本
     */
    @Override
    public byte[] der() {
        return Arrays.copyOf(der, der.length);
    }
}
