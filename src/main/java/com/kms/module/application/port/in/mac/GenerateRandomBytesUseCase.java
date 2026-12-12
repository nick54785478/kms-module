package com.kms.module.application.port.in.mac;

import com.kms.module.application.shared.command.mac.GenerateRandomBytesCommand;
import com.kms.module.application.shared.dto.mac.RandomBytesGeneratedResult;

/**
 * 集中式密碼學安全隨機數產生 Inbound Port（UseCase）。
 *
 * <p>統一提供高熵密碼學安全亂數（8 ～ 1024 bytes），並強制封裝於防 Log 洩漏之 {@code SecretBytes}。
 */
public interface GenerateRandomBytesUseCase {

    /**
     * 產生指定長度之密碼學安全隨機位元組。
     *
     * @param command 安全隨機數命令物件
     * @return {@link RandomBytesGeneratedResult}
     */
    RandomBytesGeneratedResult generateRandomBytes(GenerateRandomBytesCommand command);
}
