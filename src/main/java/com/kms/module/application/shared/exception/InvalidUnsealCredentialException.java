package com.kms.module.application.shared.exception;

/**
 * 當傳入之解封分片（Unseal Share）無效、格式錯誤或驗章失敗時拋出之例外。
 */
public class InvalidUnsealCredentialException extends KmsException {

    /**
     * 建立解封憑證無效例外。
     *
     * @param message 錯誤說明（不可包含分片內容）
     */
    public InvalidUnsealCredentialException(String message) {
        super(KmsErrorCode.INTEGRITY_CHECK_FAILED, message);
    }

    /**
     * 建立包含底層原因的解封憑證無效例外。
     *
     * @param message 錯誤說明（不可包含分片內容）
     * @param cause   底層異常
     */
    public InvalidUnsealCredentialException(String message, Throwable cause) {
        super(KmsErrorCode.INTEGRITY_CHECK_FAILED, message, cause);
    }
}
