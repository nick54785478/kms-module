package com.kms.module.application.port.in.barrier;

import com.kms.module.application.shared.command.barrier.RekeyBarrierCommand;
import com.kms.module.application.shared.dto.barrier.BarrierRekeyedResult;
import com.kms.module.application.shared.exception.BarrierNotInitializedException;
import com.kms.module.application.shared.exception.BarrierSealedException;
import com.kms.module.application.shared.exception.KmsEngineUnavailableException;

/**
 * 更換金鑰保險箱解封分片（Rekey）之 Inbound Port（Use Case）。
 *
 * <p>僅於保險箱已解封（{@code UNSEALED}）時可用；以新分片重新包裹既有 Root Key，
 * 立即廢止舊分片，且不影響既有已加密業務金鑰之可用性。
 */
public interface RekeyBarrierUseCase {

    /**
     * 執行保險箱解封分片更換（Rekey）。
     *
     * @param command 更換分片命令，指定新分片總數與門檻數
     * @return 新分片清單與狀態結果 DTO
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱目前處於封存鎖定狀態
     * @throws KmsEngineUnavailableException  若底層引擎暫時無法連線
     */
    BarrierRekeyedResult rekey(RekeyBarrierCommand command);
}
