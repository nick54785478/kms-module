package com.kms.module.application.shared.command.envelope;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.AadContext;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;

/**
 * 單筆信封加密命令物件（CQRS Command）。
 *
 * <p>支援 0-byte 空明文與任意多 MB 負載（由本地 DEK 執行 AES-256-GCM 加速加密）。
 *
 * @param keyRef    外層 KEK 邏輯金鑰路徑（不可為 {@code null}）
 * @param plaintext 待加密明文敏感位元組（不可為 {@code null} 或已清零）
 * @param aad       選填之 AEAD 額外認證上下文（將與信封標頭合併為 BoundAAD）
 */
public record SealDataCommand(
        KeyRef keyRef,
        SecretBytes plaintext,
        AadContext aad
) {

    /**
     * 建構期驗證必要參數。
     *
     * @throws InvalidKmsArgumentException 當 {@code keyRef} 或 {@code plaintext} 不合法時拋出
     */
    public SealDataCommand {
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
        if (plaintext == null) {
            throw new InvalidKmsArgumentException("plaintext must not be null");
        }
        if (plaintext.isZeroized()) {
            throw new InvalidKmsArgumentException("plaintext has already been zeroized");
        }
        aad = (aad == null) ? AadContext.empty() : aad;
    }
}
