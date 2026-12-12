package com.kms.module.application.shared.command.envelope;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.AadContext;

/**
 * 單筆信封解密命令物件（CQRS Command）。
 *
 * @param encodedCiphertext 廠商無關之 {@code kms:v1:...} 信封密文字串
 * @param aad               解密驗證用之業務 AAD 上下文（須與加密時完全一致）
 */
public record OpenDataCommand(
        String encodedCiphertext,
        AadContext aad
) {

    /**
     * 建構期驗證密文字串非空。
     *
     * @throws InvalidKmsArgumentException 當密文字串為空時拋出
     */
    public OpenDataCommand {
        if (encodedCiphertext == null || encodedCiphertext.isBlank()) {
            throw new InvalidKmsArgumentException("encodedCiphertext must not be null or blank");
        }
        aad = (aad == null) ? AadContext.empty() : aad;
    }
}
