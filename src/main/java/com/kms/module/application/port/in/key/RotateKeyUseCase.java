package com.kms.module.application.port.in.key;

import com.kms.module.application.shared.command.key.RotateKeyCommand;
import com.kms.module.application.shared.dto.key.KeyRotatedResult;

/**
 * 執行金鑰零停機輪換之 Inbound Port（Use Case）。
 */
public interface RotateKeyUseCase {

    /**
     * 產生遞增之新版金鑰並切換為主要版本，同時即時失效該金鑰之本地快取。
     *
     * @param command 輪換命令
     * @return 輪換完成結果 DTO
     */
    KeyRotatedResult rotateKey(RotateKeyCommand command);
}
