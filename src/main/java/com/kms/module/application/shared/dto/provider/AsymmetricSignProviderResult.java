package com.kms.module.application.shared.dto.provider;

import com.kms.module.application.shared.security.KeyAlgorithm;
import java.util.Arrays;

/**
 * 底層引擎數位簽章回應純資料載體（Pure Data Carrier）。
 *
 * @param signature  數位簽章原始位元組
 * @param keyVersion 實際使用之金鑰版本號
 * @param algorithm  簽章演算法
 * @param providerId 底層引擎識別名稱
 */
public record AsymmetricSignProviderResult(
        byte[] signature,
        int keyVersion,
        KeyAlgorithm algorithm,
        String providerId
) {

    /**
     * 建構期建立簽章位元組防禦性複本。
     */
    public AsymmetricSignProviderResult {
        signature = (signature == null) ? new byte[0] : Arrays.copyOf(signature, signature.length);
    }

    /**
     * 回傳簽章位元組防禦性複本。
     *
     * @return 簽章位元組複本
     */
    @Override
    public byte[] signature() {
        return Arrays.copyOf(signature, signature.length);
    }
}
