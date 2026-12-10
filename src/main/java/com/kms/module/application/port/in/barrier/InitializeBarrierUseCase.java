package com.kms.module.application.port.in.barrier;

import com.kms.module.application.shared.command.barrier.InitializeBarrierCommand;
import com.kms.module.application.shared.dto.barrier.BarrierInitializedResult;
import com.kms.module.application.shared.exception.BarrierAlreadyInitializedException;
import com.kms.module.application.shared.exception.KmsEngineUnavailableException;

/**
 * 初始化金鑰保險箱之 Inbound Port（Use Case）。
 *
 * <p>負責首次建立底層保險箱（如 OpenBao）之根金鑰與 Shamir 分片配置，
 * 並一次性回傳解封分片與初始 Root Token。
 */
public interface InitializeBarrierUseCase {

    /**
     * 執行金鑰保險箱初始化。
     *
     * @param command 初始化命令，包含分片總數與解封門檻數
     * @return 初始化結果 DTO，包含一次性解封分片與初始 Root Token
     * @throws BarrierAlreadyInitializedException 若保險箱已完成初始化
     * @throws KmsEngineUnavailableException      若底層引擎暫時無法連線
     */
    BarrierInitializedResult initialize(InitializeBarrierCommand command);
}
