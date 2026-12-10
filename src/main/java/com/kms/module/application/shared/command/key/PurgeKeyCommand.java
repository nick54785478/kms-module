package com.kms.module.application.shared.command.key;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.KeyRef;

/**
 * 不可逆清除整把邏輯金鑰之命令物件（CQRS Command）。
 *
 * <p>安全防呆：除了目標金鑰必須先開啟 {@code deletionAllowed = true} 外，
 * 本命令亦強制要求 {@code confirmPurge = true} 才允許執行。
 *
 * @param keyRef       邏輯金鑰路徑（不可帶有版本號）
 * @param confirmPurge 明確確認執行不可逆清除
 */
public record PurgeKeyCommand(
        KeyRef keyRef,
        boolean confirmPurge
) {

    /**
     * 建構期驗證必要參數與二次確認旗標。
     */
    public PurgeKeyCommand {
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
        if (keyRef.hasVersion()) {
            throw new InvalidKmsArgumentException("purgeKey keyRef must not contain a version segment");
        }
        if (!confirmPurge) {
            throw new InvalidKmsArgumentException("confirmPurge must be true to execute irreversible key purge");
        }
    }
}
