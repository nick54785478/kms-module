package com.kms.module.application.shared.dto.provider;

import com.kms.module.application.shared.security.KeyAlgorithm;
import java.util.Arrays;

/**
 * 底層引擎 HMAC 計算回應純資料載體（Pure Data Carrier）。
 *
 * @param mac        HMAC 標籤原始位元組
 * @param keyVersion 實際使用之金鑰版本號
 * @param algorithm  HMAC 演算法
 * @param providerId 底層引擎識別名稱
 */
public record MacSignProviderResult(
        byte[] mac,
        int keyVersion,
        KeyAlgorithm algorithm,
        String providerId
) {

    /**
     * 建構期對 MAC 建立防禦性複本。
     */
    public MacSignProviderResult {
        mac = (mac == null) ? new byte[0] : Arrays.copyOf(mac, mac.length);
    }

    /**
     * 回傳 MAC 標籤防禦性複本。
     *
     * @return MAC 位元組複本
     */
    @Override
    public byte[] mac() {
        return Arrays.copyOf(mac, mac.length);
    }
}
