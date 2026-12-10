package com.kms.module.application.port.in.barrier;

import com.kms.module.application.shared.command.barrier.SealBarrierCommand;
import com.kms.module.application.shared.dto.barrier.BarrierSealedResult;
import com.kms.module.application.shared.exception.BarrierNotInitializedException;
import com.kms.module.application.shared.exception.KmsEngineUnavailableException;

/**
 * 封存鎖定金鑰保險箱之 Inbound Port（Use Case）。
 *
 * <p>執行緊急或例行封存，同步鎖定底層保險箱（如 OpenBao）並聯動清零
 * 應用程式端快取的所有明文 DEK 與公鑰，確保記憶體零殘留。
 */
public interface SealBarrierUseCase {

    /**
     * 封存金鑰保險箱並聯動清零本地快取。
     *
     * @param command 封存命令
     * @return 封存結果 DTO
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws KmsEngineUnavailableException  若底層引擎暫時無法連線
     */
    BarrierSealedResult seal(SealBarrierCommand command);
}
