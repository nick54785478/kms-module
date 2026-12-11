package com.kms.module.presentation.resource.out;

/**
 * KMS API 統一錯誤回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param errorCode 標準 KMS 錯誤碼名稱
 * @param message   脫敏後之錯誤說明
 * @param retryable 此錯誤是否允許呼叫端進行退避重試
 */
public record KmsErrorReturnedResource(
        String errorCode,
        String message,
        boolean retryable
) {
}
