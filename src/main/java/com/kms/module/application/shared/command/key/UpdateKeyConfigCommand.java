package com.kms.module.application.shared.command.key;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.KeyRef;

/**
 * 調整金鑰版本門檻與刪除保護組態之命令物件（CQRS Command）。
 *
 * <p>對應 OpenBao {@code POST /v1/transit/keys/:name/config}，可用於停用過舊版本解密、
 * 限制最低加密版本或開啟刪除保護開關。
 *
 * @param keyRef               邏輯金鑰路徑（不可帶有版本號）
 * @param minDecryptionVersion 最低允許解密之版本號（{@code null} 表示維持原設定，若提供則須 {@code >= 1}）
 * @param minEncryptionVersion 最低允許加密之版本號（{@code null} 表示維持原設定，若提供則須 {@code >= 0}）
 * @param deletionAllowed      是否允許執行不可逆清除（{@code null} 表示維持原設定）
 */
public record UpdateKeyConfigCommand(
        KeyRef keyRef,
        Integer minDecryptionVersion,
        Integer minEncryptionVersion,
        Boolean deletionAllowed
) {

    /**
     * 建構期驗證參數合法性。
     */
    public UpdateKeyConfigCommand {
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
        if (keyRef.hasVersion()) {
            throw new InvalidKmsArgumentException("updateKeyConfig keyRef must not contain a version segment");
        }
        if (minDecryptionVersion != null && minDecryptionVersion < 1) {
            throw new InvalidKmsArgumentException("minDecryptionVersion must be >= 1");
        }
        if (minEncryptionVersion != null && minEncryptionVersion < 0) {
            throw new InvalidKmsArgumentException("minEncryptionVersion must be >= 0");
        }
        if (minDecryptionVersion == null && minEncryptionVersion == null && deletionAllowed == null) {
            throw new InvalidKmsArgumentException("At least one config field must be provided");
        }
    }
}
