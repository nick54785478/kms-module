package com.kms.module.application.shared.command.routing;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.AadContext;
import com.kms.module.application.shared.security.KeyRef;

/**
 * 跨後端密文零停機遷移命令物件（CQRS Command）。
 *
 * <p>支援將既有 {@code kms:v1:...} 對稱直接密文（Mode {@code 0x01}）或單筆信封密文（Mode {@code 0x02}）
 * 從來源後端引擎無縫遷移至目標後端引擎（預設為目前主力寫入引擎），並保持完整 AAD 綁定與記憶體清零。
 *
 * @param encodedCiphertext 既有之 {@code kms:v1:...} 標準密文字串
 * @param targetProviderId  選填：目標後端引擎識別（若為 {@code null} 或空白則預設遷移至目前主力寫入引擎）
 * @param targetKeyRef      選填：目標邏輯金鑰路徑（若為 {@code null} 則沿用原密文之邏輯金鑰路徑）
 * @param aad               AEAD 認證上下文（須與原加密時完全一致，不可為 {@code null}）
 */
public record MigrateCiphertextBackendCommand(
        String encodedCiphertext,
        String targetProviderId,
        KeyRef targetKeyRef,
        AadContext aad
) {

    /**
     * 建構期驗證輸入參數。
     */
    public MigrateCiphertextBackendCommand {
        if (encodedCiphertext == null || encodedCiphertext.isBlank()) {
            throw new InvalidKmsArgumentException("encodedCiphertext must not be null or blank");
        }
        if (targetProviderId != null) {
            targetProviderId = targetProviderId.trim();
            if (targetProviderId.isEmpty()) {
                targetProviderId = null;
            }
        }
        if (targetKeyRef != null && targetKeyRef.hasVersion()) {
            throw new InvalidKmsArgumentException("targetKeyRef must not contain a version segment");
        }
        aad = (aad == null) ? AadContext.empty() : aad;
    }
}
