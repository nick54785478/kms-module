package com.kms.module.application.shared.command.key;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;

/**
 * 建立邏輯金鑰與初始版本之命令物件（CQRS Command）。
 *
 * @param keyRef          邏輯金鑰路徑（不可帶有版本號）
 * @param spec            金鑰規格（鎖定用途、演算法與保護等級）
 * @param deletionAllowed 是否允許日後刪除金鑰（預設 {@code false} 防誤刪）
 */
public record CreateKeyMaterialCommand(
        KeyRef keyRef,
        KeySpec spec,
        boolean deletionAllowed
) {

    /**
     * 建構期驗證 {@code keyRef} 與 {@code spec} 合法性。
     */
    public CreateKeyMaterialCommand {
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
        if (keyRef.hasVersion()) {
            throw new InvalidKmsArgumentException("createKey keyRef must not contain a version segment");
        }
        if (spec == null) {
            throw new InvalidKmsArgumentException("spec must not be null");
        }
    }
}
