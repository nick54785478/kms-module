package com.kms.module.application.shared.command.key;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.KeyRef;

/**
 * 執行金鑰零停機輪換之命令物件（CQRS Command）。
 *
 * <p>執行後產生遞增之最新版本並切換為主要加密版本，同時保留舊版本供歷史密文解密。
 *
 * @param keyRef 邏輯金鑰路徑（不可帶有版本號）
 */
public record RotateKeyCommand(KeyRef keyRef) {

    /**
     * 建構期驗證 {@code keyRef} 不可為空且不可包含版本號。
     */
    public RotateKeyCommand {
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
        if (keyRef.hasVersion()) {
            throw new InvalidKmsArgumentException("rotateKey keyRef must not contain a version segment");
        }
    }
}
