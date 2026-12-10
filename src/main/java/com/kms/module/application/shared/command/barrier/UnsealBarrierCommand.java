package com.kms.module.application.shared.command.barrier;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.SecretBytes;

/**
 * 解封金鑰保險箱之命令物件（CQRS Command）。
 *
 * <p>攜帶單份解封憑證／Shamir 分片；命令執行完畢後（無論成功或失敗），
 * 應用層服務將自動對 {@code keyShare} 執行記憶體清零以防止機密殘留。
 *
 * @param keyShare 單份解封分片或解封金鑰，不可為 {@code null} 且不可為空
 */
public record UnsealBarrierCommand(SecretBytes keyShare) {

    /**
     * 建構期驗證解封分片不可為空或已清零。
     *
     * @throws InvalidKmsArgumentException 當 {@code keyShare} 為 {@code null}、已清零或長度為 0 時拋出
     */
    public UnsealBarrierCommand {
        if (keyShare == null || keyShare.isZeroized() || keyShare.length() == 0) {
            throw new InvalidKmsArgumentException("keyShare must be non-null, non-empty, and not zeroized");
        }
    }
}
