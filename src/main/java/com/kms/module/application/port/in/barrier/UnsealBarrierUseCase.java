package com.kms.module.application.port.in.barrier;

import com.kms.module.application.shared.command.barrier.UnsealBarrierCommand;
import com.kms.module.application.shared.dto.barrier.BarrierUnsealedResult;
import com.kms.module.application.shared.exception.BarrierNotInitializedException;
import com.kms.module.application.shared.exception.InvalidUnsealCredentialException;
import com.kms.module.application.shared.exception.KmsEngineUnavailableException;

/**
 * 解封金鑰保險箱之 Inbound Port（Use Case）。
 *
 * <p>提交單份解封憑證或 Shamir 分片以推進解封進度；當累計合法分片達到門檻時，
 * 保險箱狀態轉換為 {@code UNSEALED}。無論成功或失敗，輸入之 {@code keyShare} 皆會於執行後清零。
 */
public interface UnsealBarrierUseCase {

    /**
     * 提交單份解封分片執行解封。
     *
     * @param command 解封命令，包含單份 {@code SecretBytes} 分片
     * @return 本次提交後之保險箱狀態與進度 DTO
     * @throws BarrierNotInitializedException   若保險箱尚未初始化
     * @throws InvalidUnsealCredentialException 若分片無效或驗章失敗
     * @throws KmsEngineUnavailableException    若底層引擎暫時無法連線
     */
    BarrierUnsealedResult unseal(UnsealBarrierCommand command);
}
