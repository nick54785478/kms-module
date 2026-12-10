package com.kms.module.application.shared.exception;

/**
 * 輸入參數不合法時拋出之例外（對應 {@link KmsErrorCode#INVALID_ARGUMENT}）。
 */
public class InvalidKmsArgumentException extends KmsException {

    /**
     * 建立參數不合法例外。
     *
     * @param message 參數錯誤說明
     */
    public InvalidKmsArgumentException(String message) {
        super(KmsErrorCode.INVALID_ARGUMENT, message);
    }
}
