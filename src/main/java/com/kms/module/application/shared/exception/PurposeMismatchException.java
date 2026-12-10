package com.kms.module.application.shared.exception;

/**
 * 當呼叫操作或演算法與金鑰鎖定之 {@code KeyPurpose} 不相容時拋出之例外（對應 {@link KmsErrorCode#PURPOSE_MISMATCH}）。
 */
public class PurposeMismatchException extends KmsException {

    /**
     * 建立金鑰用途不相容例外。
     *
     * @param message 錯誤說明
     */
    public PurposeMismatchException(String message) {
        super(KmsErrorCode.PURPOSE_MISMATCH, message);
    }
}
