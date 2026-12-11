package com.kms.module.application.shared.command.crypto;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.AadContext;

/**
 * 直接對稱解密命令物件（CQRS Command）。
 *
 * @param encodedCiphertext 廠商無關之 {@code kms:v1:...} 標準密文字串
 * @param aad               解密驗證用之 AEAD 上下文（須與加密時完全一致；若為 {@code null} 自動轉為空上下文）
 */
public record DecryptDataCommand(
        String encodedCiphertext,
        AadContext aad
) {

    /**
     * 建構期驗證密文字串非空。
     *
     * @throws InvalidKmsArgumentException 當 {@code encodedCiphertext} 為空時拋出
     */
    public DecryptDataCommand {
        if (encodedCiphertext == null || encodedCiphertext.isBlank()) {
            throw new InvalidKmsArgumentException("encodedCiphertext must not be null or blank");
        }
        aad = (aad == null) ? AadContext.empty() : aad;
    }
}
