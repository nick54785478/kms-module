package com.kms.module.application.shared.command.mac;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;

/**
 * 密碼學安全隨機數產生命令物件（CQRS Command）。
 *
 * <p>強制驗證長度邊界 {@code 8 <= lengthBytes <= 1024}，防範濫用或資源耗盡。
 *
 * @param lengthBytes   欲產生之隨機位元組長度（8 ～ 1024）
 * @param entropySource 選填之熵源提示（例如 {@code platform}、{@code seal}、{@code all}；省略則由引擎決定）
 */
public record GenerateRandomBytesCommand(
        int lengthBytes,
        String entropySource
) {

    /**
     * 允許產生之最小隨機位元組數。
     */
    public static final int MIN_LENGTH_BYTES = 8;

    /**
     * 允許產生之最大隨機位元組數。
     */
    public static final int MAX_LENGTH_BYTES = 1024;

    /**
     * 建構期驗證長度邊界與正規化選填熵源名稱。
     *
     * @throws InvalidKmsArgumentException 當 {@code lengthBytes} 不在 8～1024 範圍內時拋出
     */
    public GenerateRandomBytesCommand {
        if (lengthBytes < MIN_LENGTH_BYTES || lengthBytes > MAX_LENGTH_BYTES) {
            throw new InvalidKmsArgumentException(
                    "lengthBytes must be between " + MIN_LENGTH_BYTES + " and " + MAX_LENGTH_BYTES
            );
        }
        entropySource = (entropySource == null || entropySource.isBlank()) ? "platform" : entropySource.trim();
    }

    /**
     * 以預設平台熵源建立安全隨機數命令。
     *
     * @param lengthBytes 隨機位元組長度（8 ～ 1024）
     * @return {@link GenerateRandomBytesCommand}
     */
    public static GenerateRandomBytesCommand ofBytes(int lengthBytes) {
        return new GenerateRandomBytesCommand(lengthBytes, "platform");
    }
}
