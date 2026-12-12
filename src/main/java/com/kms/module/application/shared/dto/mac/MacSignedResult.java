package com.kms.module.application.shared.dto.mac;

import com.kms.module.application.shared.security.KeyAlgorithm;
import java.util.Arrays;

/**
 * HMAC 計算結果純資料載體（Pure Data Carrier DTO）。
 *
 * @param mac        HMAC 標籤原始位元組（32 bytes 或 64 bytes）
 * @param keyRef     邏輯金鑰路徑
 * @param keyVersion 實際使用之金鑰版本號
 * @param algorithm  HMAC 演算法（{@code HMAC_SHA256} 或 {@code HMAC_SHA512}）
 * @param providerId 底層引擎識別名稱
 */
public record MacSignedResult(
        byte[] mac,
        String keyRef,
        int keyVersion,
        KeyAlgorithm algorithm,
        String providerId
) {

    /**
     * 建構期建立 MAC 位元組防禦性複本。
     */
    public MacSignedResult {
        mac = (mac == null) ? new byte[0] : Arrays.copyOf(mac, mac.length);
    }

    /**
     * 回傳 MAC 標籤位元組防禦性複本。
     *
     * @return MAC 位元組複本
     */
    @Override
    public byte[] mac() {
        return Arrays.copyOf(mac, mac.length);
    }
}
