package com.kms.module.application.shared.exception;

/**
 * 找不到對應之底層 KMS 引擎實作或密文所屬引擎與當前配置不相符時拋出之例外。
 */
public class ProviderNotFoundException extends KmsException {

    /**
     * 建立找不到引擎例外。
     *
     * @param message 錯誤說明
     */
    public ProviderNotFoundException(String message) {
        super(KmsErrorCode.PROVIDER_NOT_FOUND, message);
    }
}
