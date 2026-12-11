package com.kms.module.application.port.in.crypto;

import com.kms.module.application.shared.command.crypto.EncryptDataCommand;
import com.kms.module.application.shared.dto.crypto.DataEncryptedResult;

/**
 * 直接對稱加密 Inbound Port（UseCase）。
 *
 * <p>針對小型敏感資料（{@code <= 64 KiB}，如 Token、連線密碼、短個資）執行對稱 AEAD 加密，
 * 並封裝為廠商無關之 {@code kms:v1:...} 標準密文格式回傳。
 */
public interface EncryptDataUseCase {

    /**
     * 使用指定對稱金鑰最新版本加密明文資料。
     *
     * @param command 對稱加密命令物件
     * @return 封裝後之 {@link DataEncryptedResult}
     */
    DataEncryptedResult encrypt(EncryptDataCommand command);
}
