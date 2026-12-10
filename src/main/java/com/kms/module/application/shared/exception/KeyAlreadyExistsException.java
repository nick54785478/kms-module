package com.kms.module.application.shared.exception;

/**
 * 當嘗試建立已存在之邏輯金鑰時拋出之例外（對應 {@link KmsErrorCode#KEY_ALREADY_EXISTS}）。
 */
public class KeyAlreadyExistsException extends KmsException {

    /**
     * 建立金鑰已存在例外。
     *
     * @param message 錯誤說明
     */
    public KeyAlreadyExistsException(String message) {
        super(KmsErrorCode.KEY_ALREADY_EXISTS, message);
    }
}
