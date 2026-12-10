package com.kms.module.application.shared.exception;

/**
 * 當金鑰版本處於停用、已裁剪或已銷毀狀態不可使用時拋出之例外（對應 {@link KmsErrorCode#KEY_VERSION_UNUSABLE}）。
 */
public class KeyVersionUnusableException extends KmsException {

    /**
     * 建立金鑰版本不可用例外。
     *
     * @param message 錯誤說明
     */
    public KeyVersionUnusableException(String message) {
        super(KmsErrorCode.KEY_VERSION_UNUSABLE, message);
    }
}
