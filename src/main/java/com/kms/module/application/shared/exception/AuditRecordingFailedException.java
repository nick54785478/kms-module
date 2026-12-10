package com.kms.module.application.shared.exception;

/**
 * 當系統啟用 Fail-Closed 稽核模式且稽核記錄寫入失敗時拋出之例外。
 */
public class AuditRecordingFailedException extends KmsException {

    /**
     * 建立稽核記錄失敗例外。
     *
     * @param message 錯誤說明
     * @param cause   底層稽核寫入異常
     */
    public AuditRecordingFailedException(String message, Throwable cause) {
        super(KmsErrorCode.AUDIT_HOOK_FAILED, message, cause);
    }
}
