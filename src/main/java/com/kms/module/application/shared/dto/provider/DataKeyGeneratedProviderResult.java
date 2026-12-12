package com.kms.module.application.shared.dto.provider;

import com.kms.module.application.shared.security.SecretBytes;
import java.util.Arrays;

/**
 * 底層引擎產生資料金鑰（DataKey）回應純資料載體（Pure Data Carrier）。
 *
 * @param plaintextDek 256-bit 明文 DEK 敏感位元組（呼叫端使用完畢必清零）
 * @param encryptedDek 經底層 KEK 包裹之密文 DEK（如 OpenBao {@code vault:vN:...} 位元組）
 * @param keyVersion   包裹此 DEK 所使用之 KEK 版本號
 * @param providerId   底層引擎識別名稱
 */
public record DataKeyGeneratedProviderResult(
        SecretBytes plaintextDek,
        byte[] encryptedDek,
        int keyVersion,
        String providerId
) {

    /**
     * 建構期對密文 DEK 位元組建立防禦性複本。
     */
    public DataKeyGeneratedProviderResult {
        encryptedDek = (encryptedDek == null) ? new byte[0] : Arrays.copyOf(encryptedDek, encryptedDek.length);
    }

    /**
     * 回傳密文 DEK 位元組防禦性複本。
     *
     * @return 密文 DEK 位元組複本
     */
    @Override
    public byte[] encryptedDek() {
        return Arrays.copyOf(encryptedDek, encryptedDek.length);
    }
}
