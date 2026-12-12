package com.kms.module.application.shared.command.key;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.KeyRef;

/**
 * 調整金鑰刪除保護開關（{@code deletionAllowed}）之命令物件（CQRS Command）。
 *
 * <p>屬高風險破壞性操作前置關卡（與日常版本門檻調整分離，便於獨立套用高權限 RBAC 與資安稽核告警），
 * 底層對應 OpenBao {@code POST /v1/transit/keys/:name/config}。
 *
 * @param keyRef          邏輯金鑰路徑（不可帶有版本號）
 * @param deletionAllowed 是否允許後續執行不可逆清除（{@code true} 解鎖，{@code false} 上鎖保護）
 */
public record UpdateKeyDeletionProtectionCommand(
        KeyRef keyRef,
        boolean deletionAllowed
) {

    /**
     * 建構期驗證參數合法性。
     */
    public UpdateKeyDeletionProtectionCommand {
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
        if (keyRef.hasVersion()) {
            throw new InvalidKmsArgumentException(
                    "updateKeyDeletionProtection keyRef must not contain a version segment"
            );
        }
    }
}
