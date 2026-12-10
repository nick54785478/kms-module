package com.kms.module.application.shared.exception;

/**
 * 當查無指定金鑰或版本時拋出之例外（對應 {@link KmsErrorCode#KEY_NOT_FOUND}）。
 */
public class KeyNotFoundException extends KmsException {

    /**
     * 建立查無金鑰例外。
     *
     * @param message 錯誤說明
     */
    public KeyNotFoundException(String message) {
        super(KmsErrorCode.KEY_NOT_FOUND, message);
    }
}
