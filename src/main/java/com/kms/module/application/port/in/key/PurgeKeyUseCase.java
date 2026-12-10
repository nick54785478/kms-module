package com.kms.module.application.port.in.key;

import com.kms.module.application.shared.command.key.PurgeKeyCommand;
import com.kms.module.application.shared.dto.key.KeyPurgedResult;

/**
 * 不可逆清除整把邏輯金鑰之 Inbound Port（Use Case）。
 */
public interface PurgeKeyUseCase {

    /**
     * 徹底清除已開啟 {@code deletionAllowed} 之邏輯金鑰與全部版本材料，並清除本地快取。
     *
     * @param command 清除命令（須明確確認 {@code confirmPurge = true}）
     * @return 清除結果 DTO
     */
    KeyPurgedResult purgeKey(PurgeKeyCommand command);
}
