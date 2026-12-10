package com.kms.module.application.port.in.key;

import com.kms.module.application.shared.command.key.UpdateKeyConfigCommand;
import com.kms.module.application.shared.dto.key.KeyConfigUpdatedResult;

/**
 * 調整金鑰版本門檻與刪除保護組態之 Inbound Port（Use Case）。
 */
public interface UpdateKeyConfigUseCase {

    /**
     * 更新 {@code minDecryptionVersion}、{@code minEncryptionVersion} 或 {@code deletionAllowed}，
     * 並同步失效該金鑰之本地快取。
     *
     * @param command 更新組態命令
     * @return 更新完成結果 DTO
     */
    KeyConfigUpdatedResult updateKeyConfig(UpdateKeyConfigCommand command);
}
