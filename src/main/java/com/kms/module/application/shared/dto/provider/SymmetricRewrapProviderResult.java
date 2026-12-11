package com.kms.module.application.shared.dto.provider;

import java.util.Arrays;

/**
 * 底層引擎無明文重加密（Rewrap）回應純資料載體（Pure Data Carrier）。
 *
 * @param rawCiphertext 升級後之底層引擎原始密文負載
 * @param newKeyVersion 升級後之金鑰版本號
 * @param providerId    底層引擎識別名稱
 */
public record SymmetricRewrapProviderResult(
        byte[] rawCiphertext,
        int newKeyVersion,
        String providerId
) {

    /**
     * 建構期對位元組陣列建立防禦性複本。
     */
    public SymmetricRewrapProviderResult {
        rawCiphertext = (rawCiphertext == null) ? new byte[0] : Arrays.copyOf(rawCiphertext, rawCiphertext.length);
    }

    /**
     * 回傳升級後原始密文負載之防禦性複本。
     *
     * @return 原始密文負載複本
     */
    @Override
    public byte[] rawCiphertext() {
        return Arrays.copyOf(rawCiphertext, rawCiphertext.length);
    }
}
