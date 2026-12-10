package com.kms.module.application.shared.command.barrier;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;

/**
 * 更換金鑰保險箱解封分片（Rekey）之命令物件（CQRS Command）。
 *
 * <p>僅在保險箱處於 {@code UNSEALED} 狀態下可用；更換解封分片只會以新分片重新包裹
 * 既有的 Root Key，無須重新加密既有業務金鑰。
 *
 * @param secretShares    新的解封分片總數（1..255）
 * @param secretThreshold 新的解封門檻數（{@code 1 <= secretThreshold <= secretShares}）
 */
public record RekeyBarrierCommand(int secretShares, int secretThreshold) {

    private static final int MAX_SHARES = 255;

    /**
     * 建構期驗證新 Shamir 分片與門檻參數合法性。
     *
     * @throws InvalidKmsArgumentException 當分片總數或門檻數超出合法範圍時拋出
     */
    public RekeyBarrierCommand {
        if (secretShares < 1 || secretShares > MAX_SHARES) {
            throw new InvalidKmsArgumentException("secretShares must be between 1 and " + MAX_SHARES);
        }
        if (secretThreshold < 1 || secretThreshold > secretShares) {
            throw new InvalidKmsArgumentException("secretThreshold must be between 1 and secretShares");
        }
    }
}
