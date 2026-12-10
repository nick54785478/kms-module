package com.kms.module.application.shared.command.barrier;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;

/**
 * 初始化金鑰保險箱之命令物件（CQRS Command）。
 *
 * <p>用於首次初始化 OpenBao（或測試用記憶體保險箱）的 Root Key 與 Shamir 分片配置。
 *
 * @param secretShares    要產生的解封分片總數（必須介於 1 與 255 之間）
 * @param secretThreshold 解封所需的最少分片門檻數（必須滿足 {@code 1 <= secretThreshold <= secretShares}）
 */
public record InitializeBarrierCommand(int secretShares, int secretThreshold) {

    private static final int MAX_SHARES = 255;

    /**
     * 建構期驗證 Shamir 分片與門檻參數合法性。
     *
     * @throws InvalidKmsArgumentException 當分片總數或門檻數超出合法範圍時拋出
     */
    public InitializeBarrierCommand {
        if (secretShares < 1 || secretShares > MAX_SHARES) {
            throw new InvalidKmsArgumentException("secretShares must be between 1 and " + MAX_SHARES);
        }
        if (secretThreshold < 1 || secretThreshold > secretShares) {
            throw new InvalidKmsArgumentException("secretThreshold must be between 1 and secretShares");
        }
    }
}
