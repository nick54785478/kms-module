package com.kms.module.application.shared.exception;

/**
 * 當保險箱處於封存鎖定狀態卻呼叫需解封之敏感操作（如 Rekey 或加解密）時拋出之例外。
 */
public class BarrierSealedException extends KmsException {

    /**
     * 建立保險箱封存中例外。
     *
     * @param message 錯誤說明
     */
    public BarrierSealedException(String message) {
        super(KmsErrorCode.BARRIER_SEALED, message);
    }
}
