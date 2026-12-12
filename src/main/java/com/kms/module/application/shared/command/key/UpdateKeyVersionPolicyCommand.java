package com.kms.module.application.shared.command.key;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.KeyRef;

/**
 * 調整金鑰最低解密與加密版本門檻策略之命令物件（CQRS Command）。
 *
 * <p>屬日常輪換與舊版軟停用維運操作（可隨時調回舊版完成秒級回滾），
 * 底層對應 OpenBao {@code POST /v1/transit/keys/:name/config}。
 *
 * @param keyRef               邏輯金鑰路徑（不可帶有版本號）
 * @param minDecryptionVersion 最低允許解密之版本號（{@code null} 表示維持原設定，若提供則須 {@code >= 1}）
 * @param minEncryptionVersion 最低允許加密之版本號（{@code null} 表示維持原設定，若提供則須 {@code >= 0}）
 */
public record UpdateKeyVersionPolicyCommand(
        KeyRef keyRef,
        Integer minDecryptionVersion,
        Integer minEncryptionVersion
) {

    /**
     * 建構期驗證版本門檻參數合法性。
     */
    public UpdateKeyVersionPolicyCommand {
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
        if (keyRef.hasVersion()) {
            throw new InvalidKmsArgumentException("updateKeyVersionPolicy keyRef must not contain a version segment");
        }
        if (minDecryptionVersion != null && minDecryptionVersion < 1) {
            throw new InvalidKmsArgumentException("minDecryptionVersion must be >= 1");
        }
        if (minEncryptionVersion != null && minEncryptionVersion < 0) {
            throw new InvalidKmsArgumentException("minEncryptionVersion must be >= 0");
        }
        if (minDecryptionVersion == null && minEncryptionVersion == null) {
            throw new InvalidKmsArgumentException(
                    "At least one of minDecryptionVersion or minEncryptionVersion must be provided"
            );
        }
    }
}
