package com.kms.module.application.shared.exception;

/**
 * 當保險箱尚未初始化卻呼叫解封、封存或 Rekey 時拋出之例外。
 */
public class BarrierNotInitializedException extends KmsException {

    /**
     * 建立保險箱未初始化例外。
     *
     * @param message 錯誤說明
     */
    public BarrierNotInitializedException(String message) {
        super(KmsErrorCode.BARRIER_UNINITIALIZED, message);
    }
}
