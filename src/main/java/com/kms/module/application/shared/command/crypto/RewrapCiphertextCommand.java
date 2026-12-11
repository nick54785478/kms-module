package com.kms.module.application.shared.command.crypto;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.AadContext;
import com.kms.module.application.shared.security.KeyRef;

/**
 * 無明文暴露重加密／版本升級命令物件（CQRS Command）。
 *
 * <p>當 {@code targetKeyRef} 為 {@code null} 或與原密文所屬金鑰相同時，底層 OpenBao 會直接呼叫
 * {@code /v1/transit/rewrap/:name} 於引擎內部將舊版密文升級為最新版本，全程零明文離開 OpenBao；
 * 當 {@code targetKeyRef} 指定為另一把不同金鑰時，應用服務會於受控記憶體內安全跨金鑰重加密並立即清零。
 *
 * @param encodedCiphertext 既有之 {@code kms:v1:...} 標準密文字串
 * @param targetKeyRef      選填之目標邏輯金鑰路徑（{@code null} 代表原金鑰升級至最新版本）
 * @param aad               AEAD 認證上下文（須與原密文加密時一致；若為 {@code null} 自動轉為空上下文）
 */
public record RewrapCiphertextCommand(
        String encodedCiphertext,
        KeyRef targetKeyRef,
        AadContext aad
) {

    /**
     * 建構期驗證既有密文字串不可為空。
     *
     * @throws InvalidKmsArgumentException 當 {@code encodedCiphertext} 為空時拋出
     */
    public RewrapCiphertextCommand {
        if (encodedCiphertext == null || encodedCiphertext.isBlank()) {
            throw new InvalidKmsArgumentException("encodedCiphertext must not be null or blank");
        }
        aad = (aad == null) ? AadContext.empty() : aad;
    }
}
