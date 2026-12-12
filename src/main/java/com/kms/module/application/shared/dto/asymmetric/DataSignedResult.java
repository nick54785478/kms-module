package com.kms.module.application.shared.dto.asymmetric;

import com.kms.module.application.shared.security.KeyAlgorithm;
import java.util.Arrays;

/**
 * 數位簽章結果純資料載體（Pure Data Carrier DTO）。
 *
 * @param signature  數位簽章原始位元組
 * @param keyRef     簽章使用之邏輯金鑰路徑
 * @param keyVersion 實際簽章之金鑰版本號
 * @param algorithm  實際使用之簽章演算法
 * @param providerId 執行簽章之底層引擎識別名稱
 */
public record DataSignedResult(
        byte[] signature,
        String keyRef,
        int keyVersion,
        KeyAlgorithm algorithm,
        String providerId
) {

    /**
     * 建構期建立簽章位元組防禦性複本。
     */
    public DataSignedResult {
        signature = (signature == null) ? new byte[0] : Arrays.copyOf(signature, signature.length);
    }

    /**
     * 回傳數位簽章位元組防禦性複本。
     *
     * @return 簽章位元組複本
     */
    @Override
    public byte[] signature() {
        return Arrays.copyOf(signature, signature.length);
    }
}
