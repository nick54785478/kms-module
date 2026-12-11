package com.kms.module.application.port.in.crypto;

import com.kms.module.application.shared.command.crypto.DecryptDataCommand;
import com.kms.module.application.shared.dto.crypto.DataDecryptedResult;

/**
 * 直接對稱解密 Inbound Port（UseCase）。
 *
 * <p>解析 {@code kms:v1:...} 標準密文，核對 AEAD 上下文（{@code AadContext}）與密文完整性，
 * 並以可安全清零之 {@code SecretBytes} 回傳還原明文。
 */
public interface DecryptDataUseCase {

    /**
     * 解密標準 {@code kms:v1:...} 密文字串。
     *
     * @param command 對稱解密命令物件
     * @return 內含還原明文之 {@link DataDecryptedResult}
     */
    DataDecryptedResult decrypt(DecryptDataCommand command);
}
