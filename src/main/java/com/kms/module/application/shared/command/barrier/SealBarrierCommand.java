package com.kms.module.application.shared.command.barrier;

/**
 * 封存鎖定金鑰保險箱之命令物件（CQRS Command）。
 *
 * <p>執行後會鎖定底層 OpenBao 保險箱並聯動清空應用程式端快取的所有明文 DEK，
 * 達到緊急一鍵止血的效果。
 *
 * @param reason 選填之封存原因（僅供稽核識別，不得包含機密資訊）
 */
public record SealBarrierCommand(String reason) {

    /**
     * 建立不附帶原因說明的預設封存命令。
     *
     * @return {@link SealBarrierCommand} 實例
     */
    public static SealBarrierCommand now() {
        return new SealBarrierCommand("manual-seal");
    }
}
