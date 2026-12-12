package com.kms.module.application.shared.command.asymmetric;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.KeyRef;
import java.util.Arrays;

/**
 * 非對稱私鑰解密命令物件（CQRS Command，例如 RSA-OAEP-2048-SHA256）。
 *
 * @param keyRef     解密金鑰邏輯路徑（須為 {@code ASYMMETRIC_DECRYPT} 用途；可附帶版本號）
 * @param ciphertext 經對應公鑰加密後之原始密文位元組（不可為空）
 */
public record DecryptAsymmetricDataCommand(
        KeyRef keyRef,
        byte[] ciphertext
) {

    /**
     * 建構期驗證必要參數並對密文位元組建立防禦性複本。
     *
     * @throws InvalidKmsArgumentException 當參數為空時拋出
     */
    public DecryptAsymmetricDataCommand {
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
        if (ciphertext == null || ciphertext.length == 0) {
            throw new InvalidKmsArgumentException("ciphertext must not be null or empty");
        }
        ciphertext = Arrays.copyOf(ciphertext, ciphertext.length);
    }

    /**
     * 回傳密文位元組防禦性複本。
     *
     * @return 密文位元組複本
     */
    @Override
    public byte[] ciphertext() {
        return Arrays.copyOf(ciphertext, ciphertext.length);
    }
}
