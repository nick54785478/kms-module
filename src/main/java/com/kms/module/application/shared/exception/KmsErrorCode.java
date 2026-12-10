package com.kms.module.application.shared.exception;

/**
 * KMS 模組統一標準錯誤碼列舉。
 *
 * <p>明確區分可重試（{@link #isRetryable()} 為 {@code true}）與不可重試錯誤，
 * 讓宿主系統與容錯重試機制（如 Resilience4j）得以精準判斷處置策略。
 */
public enum KmsErrorCode {

    /**
     * 輸入參數不合法（例如分片數小於門檻、空憑證等）。
     */
    INVALID_ARGUMENT(false),

    /**
     * 保險箱尚未初始化，無法執行解封、封存或金鑰操作。
     */
    BARRIER_UNINITIALIZED(false),

    /**
     * 保險箱已完成初始化，禁止重複初始化。
     */
    BARRIER_ALREADY_INITIALIZED(false),

    /**
     * 保險箱目前處於封存鎖定狀態，拒絕執行需解封之敏感操作。
     */
    BARRIER_SEALED(false),

    /**
     * 解封分片無效、損毀或驗章失敗。
     */
    INTEGRITY_CHECK_FAILED(false),

    /**
     * 查無指定金鑰或版本。
     */
    KEY_NOT_FOUND(false),

    /**
     * 金鑰識別符已存在。
     */
    KEY_ALREADY_EXISTS(false),

    /**
     * 金鑰版本處於停用、待銷毀或已銷毀狀態，不可使用。
     */
    KEY_VERSION_UNUSABLE(false),

    /**
     * 呼叫操作與金鑰鎖定之用途不相容。
     */
    PURPOSE_MISMATCH(false),

    /**
     * 找不到對應的底層引擎實作。
     */
    PROVIDER_NOT_FOUND(false),

    /**
     * 底層 OpenBao / HSM / 外部引擎暫時不可用或網路逾時（允許退避重試）。
     */
    ENGINE_UNAVAILABLE(true),

    /**
     * Fail-Closed 模式下稽核事件記錄失敗。
     */
    AUDIT_HOOK_FAILED(true);

    private final boolean retryable;

    KmsErrorCode(boolean retryable) {
        this.retryable = retryable;
    }

    /**
     * 回傳該錯誤碼是否屬於暫時性、可安全退避重試的錯誤類型。
     *
     * @return 若可重試回傳 {@code true}，否則回傳 {@code false}
     */
    public boolean isRetryable() {
        return retryable;
    }
}
