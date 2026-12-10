package com.kms.module.application.shared.exception;

import java.util.Objects;

/**
 * KMS 模組統一基底執行期例外。
 *
 * <p>所有對外拋出的例外皆攜帶明確的 {@link KmsErrorCode}，且訊息內容嚴禁包含
 * 明文、金鑰材料、解封分片或原始底層敏感堆疊細節。
 */
public class KmsException extends RuntimeException {

    private final KmsErrorCode errorCode;

    /**
     * 建立不含底層原因的 KMS 例外。
     *
     * @param errorCode 標準 KMS 錯誤碼，不可為 {@code null}
     * @param message   安全脫敏後的錯誤說明
     */
    public KmsException(KmsErrorCode errorCode, String message) {
        super(message);
        this.errorCode = Objects.requireNonNull(errorCode, "errorCode must not be null");
    }

    /**
     * 建立包含底層原因的 KMS 例外。
     *
     * @param errorCode 標準 KMS 錯誤碼，不可為 {@code null}
     * @param message   安全脫敏後的錯誤說明
     * @param cause     底層異常原因
     */
    public KmsException(KmsErrorCode errorCode, String message, Throwable cause) {
        super(message, cause);
        this.errorCode = Objects.requireNonNull(errorCode, "errorCode must not be null");
    }

    /**
     * 取得標準 KMS 錯誤碼。
     *
     * @return {@link KmsErrorCode}
     */
    public KmsErrorCode getErrorCode() {
        return errorCode;
    }

    /**
     * 檢查此例外是否允許重試。
     *
     * @return 若可重試回傳 {@code true}
     */
    public boolean isRetryable() {
        return errorCode.isRetryable();
    }
}
