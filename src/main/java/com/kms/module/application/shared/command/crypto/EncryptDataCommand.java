package com.kms.module.application.shared.command.crypto;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.AadContext;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;

/**
 * 直接對稱加密命令物件（CQRS Command）。
 *
 * <p>建構期強制實施 {@code <= 64 KiB} 明文上限防呆，避免大型檔案直接灌入遠端 OpenBao Transit
 * 造成網路頻寬與記憶體耗盡（大型資料請改用信封加密／串流 AEAD）。
 *
 * @param keyRef    目標對稱金鑰路徑（不可為 {@code null}）
 * @param plaintext 待加密之明文敏感位元組（上限 65,536 bytes）
 * @param aad       選填之 AEAD 額外認證上下文（若為 {@code null} 自動轉為 {@link AadContext#empty()}）
 */
public record EncryptDataCommand(
        KeyRef keyRef,
        SecretBytes plaintext,
        AadContext aad
) {

    /**
     * 直接對稱加密允許之最大明文長度（64 KiB）。
     */
    public static final int MAX_PLAINTEXT_BYTES = 64 * 1024;

    /**
     * 建構期驗證必要參數與 64 KiB 大小上限。
     *
     * @throws InvalidKmsArgumentException 當參數為 {@code null}、明文已清零或超過 64 KiB 時拋出
     */
    public EncryptDataCommand {
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
        if (plaintext == null) {
            throw new InvalidKmsArgumentException("plaintext must not be null");
        }
        if (plaintext.isZeroized()) {
            throw new InvalidKmsArgumentException("plaintext has already been zeroized");
        }
        if (plaintext.length() > MAX_PLAINTEXT_BYTES) {
            throw new InvalidKmsArgumentException(
                    "Direct symmetric encryption plaintext exceeds 64 KiB limit ("
                            + plaintext.length() + " > " + MAX_PLAINTEXT_BYTES
                            + "); use envelope encryption for large payloads"
            );
        }
        aad = (aad == null) ? AadContext.empty() : aad;
    }
}
