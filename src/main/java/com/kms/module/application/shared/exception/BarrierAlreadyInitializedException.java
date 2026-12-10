package com.kms.module.application.shared.exception;

/**
 * 當保險箱已完成初始化卻再次嘗試初始化時拋出之例外。
 */
public class BarrierAlreadyInitializedException extends KmsException {

    /**
     * 建立保險箱已初始化例外。
     *
     * @param message 錯誤說明
     */
    public BarrierAlreadyInitializedException(String message) {
        super(KmsErrorCode.BARRIER_ALREADY_INITIALIZED, message);
    }
}
