package com.kms.module.application.shared.command.key;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.KeyRef;

/**
 * 裁剪並徹底抹除低於指定門檻之舊金鑰版本材料之命令物件（CQRS Command）。
 *
 * <p>對應 OpenBao {@code POST /v1/transit/keys/:name/trim}，此操作不可逆。
 *
 * @param keyRef              邏輯金鑰路徑（不可帶有版本號）
 * @param minAvailableVersion 保留之最低可用版本號（低於此版本之所有舊材料將被永久抹除，須 {@code >= 2}）
 */
public record TrimKeyVersionsCommand(
        KeyRef keyRef,
        int minAvailableVersion
) {

    /**
     * 建構期驗證參數合法性。
     */
    public TrimKeyVersionsCommand {
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
        if (keyRef.hasVersion()) {
            throw new InvalidKmsArgumentException("trimKeyVersions keyRef must not contain a version segment");
        }
        if (minAvailableVersion < 2) {
            throw new InvalidKmsArgumentException("minAvailableVersion must be >= 2");
        }
    }
}
