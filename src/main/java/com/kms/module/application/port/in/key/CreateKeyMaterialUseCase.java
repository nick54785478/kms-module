package com.kms.module.application.port.in.key;

import com.kms.module.application.shared.command.key.CreateKeyMaterialCommand;
import com.kms.module.application.shared.dto.key.KeyMaterialCreatedResult;

/**
 * 建立邏輯金鑰與初始版本之 Inbound Port（Use Case）。
 */
public interface CreateKeyMaterialUseCase {

    /**
     * 建立新邏輯金鑰（預設不可匯出且不可刪除），同時產生第 1 版金鑰材料。
     *
     * @param command 建立金鑰命令
     * @return 建立完成結果 DTO
     */
    KeyMaterialCreatedResult createKey(CreateKeyMaterialCommand command);
}
