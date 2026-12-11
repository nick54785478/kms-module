package com.kms.module.application.shared.dto.provider;

import java.util.Arrays;

/**
 * 底層引擎對稱加密回應純資料載體（Pure Data Carrier）。
 *
 * @param rawCiphertext 底層引擎產出之原始密文負載
 * @param keyVersion    實際使用之金鑰版本號
 * @param providerId    底層引擎識別名稱
 */
public record SymmetricEncryptProviderResult(
        byte[] rawCiphertext,
        int keyVersion,
        String providerId
) {

    /**
     * 建構期對位元組陣列建立防禦性複本。
     */
    public SymmetricEncryptProviderResult {
        rawCiphertext = (rawCiphertext == null) ? new byte[0] : Arrays.copyOf(rawCiphertext, rawCiphertext.length);
    }

    /**
     * 回傳原始密文負載之防禦性複本。
     *
     * @return 原始密文負載複本
     */
    @Override
    public byte[] rawCiphertext() {
        return Arrays.copyOf(rawCiphertext, rawCiphertext.length);
    }
}
