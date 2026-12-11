package com.kms.module.application.shared.exception;

/**
 * 密文完整性驗證失敗、AAD 不匹配或密文格式遭竄改時拋出之標準例外。
 */
public class IntegrityCheckFailedException extends KmsException {

    /**
     * 建立完整性檢查失敗例外。
     *
     * @param message 脫敏後的錯誤說明
     */
    public IntegrityCheckFailedException(String message) {
        super(KmsErrorCode.INTEGRITY_CHECK_FAILED, message);
    }

    /**
     * 建立帶底層原因之完整性檢查失敗例外。
     *
     * @param message 脫敏後的錯誤說明
     * @param cause   底層異常
     */
    public IntegrityCheckFailedException(String message, Throwable cause) {
        super(KmsErrorCode.INTEGRITY_CHECK_FAILED, message, cause);
    }
}
