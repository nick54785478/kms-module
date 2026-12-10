package com.kms.module.application.shared.exception;

/**
 * 當底層 KMS 後端（如 OpenBao Server）暫時無法連線、逾時或回應 5xx 時拋出之可重試例外。
 */
public class KmsEngineUnavailableException extends KmsException {

    /**
     * 建立底層引擎暫時不可用例外。
     *
     * @param message 錯誤說明
     * @param cause   底層異常
     */
    public KmsEngineUnavailableException(String message, Throwable cause) {
        super(KmsErrorCode.ENGINE_UNAVAILABLE, message, cause);
    }
}
