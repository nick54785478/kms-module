package com.kms.module.application.shared.security;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.exception.PurposeMismatchException;

/**
 * 金鑰密碼學規格安全基元（Technical Value Object）。
 *
 * <p>建構期強制驗證 {@link KeyPurpose} 與 {@link KeyAlgorithm} 之配對合法性，
 * 徹底防止將簽章演算法誤配給對稱加解密用途。
 *
 * @param purpose         金鑰鎖定用途
 * @param algorithm       金鑰演算法
 * @param protectionLevel 保護等級（預設建議 {@link ProtectionLevel#SOFTWARE}）
 */
public record KeySpec(
        KeyPurpose purpose,
        KeyAlgorithm algorithm,
        ProtectionLevel protectionLevel
) {

    /**
     * 建構期驗證欄位不可為空，且用途與演算法必須相容。
     *
     * @throws InvalidKmsArgumentException 當任一欄位為 {@code null} 時拋出
     * @throws PurposeMismatchException    當 {@code purpose} 與 {@code algorithm} 不匹配時拋出
     */
    public KeySpec {
        if (purpose == null) {
            throw new InvalidKmsArgumentException("purpose must not be null");
        }
        if (algorithm == null) {
            throw new InvalidKmsArgumentException("algorithm must not be null");
        }
        if (protectionLevel == null) {
            throw new InvalidKmsArgumentException("protectionLevel must not be null");
        }
        if (algorithm.supportedPurpose() != purpose) {
            throw new PurposeMismatchException(
                    "Algorithm " + algorithm + " does not support purpose " + purpose
            );
        }
    }
}
