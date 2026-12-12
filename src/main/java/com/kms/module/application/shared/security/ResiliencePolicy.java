package com.kms.module.application.shared.security;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;

/**
 * 遠端引擎容錯與重試策略參數物件（Technical Value Object）。
 *
 * <p>針對 OpenBao 或外部雲端 KMS / HSM 連線，僅對暫時性錯誤（{@code ENGINE_UNAVAILABLE}、
 * 網路逾時、HTTP 502/503/504）執行指數退避與隨機抖動（Jitter）重試；
 * 對確定性錯誤（{@code BARRIER_SEALED}、{@code INTEGRITY_CHECK_FAILED}、{@code KEY_NOT_FOUND} 等）
 * 維持 0 重試立即返回。
 *
 * @param enabled          是否啟用重試與逾時容錯保護
 * @param maxAttempts      最大嘗試次數（含首次呼叫，必須 {@code >= 1}）
 * @param initialBackoffMs 初始退避毫秒數（必須 {@code >= 0}）
 * @param maxBackoffMs     最大退避毫秒數（必須 {@code >= initialBackoffMs}）
 * @param jitterFactor     隨機抖動比例（{@code 0.0 <= jitterFactor <= 1.0}）
 * @param timeoutMs        單次呼叫逾時上限毫秒數（{@code 0} 表示不另設執行緒逾時，正整數表示逾時毫秒數）
 */
public record ResiliencePolicy(
        boolean enabled,
        int maxAttempts,
        long initialBackoffMs,
        long maxBackoffMs,
        double jitterFactor,
        long timeoutMs
) {

    /**
     * 建構期驗證容錯策略參數合法性。
     */
    public ResiliencePolicy {
        if (maxAttempts < 1 || maxAttempts > 10) {
            throw new InvalidKmsArgumentException("maxAttempts must be between 1 and 10");
        }
        if (initialBackoffMs < 0) {
            throw new InvalidKmsArgumentException("initialBackoffMs must be >= 0");
        }
        if (maxBackoffMs < initialBackoffMs) {
            throw new InvalidKmsArgumentException("maxBackoffMs must be >= initialBackoffMs");
        }
        if (jitterFactor < 0.0 || jitterFactor > 1.0) {
            throw new InvalidKmsArgumentException("jitterFactor must be between 0.0 and 1.0");
        }
        if (timeoutMs < 0) {
            throw new InvalidKmsArgumentException("timeoutMs must be >= 0");
        }
    }

    /**
     * 建立生產預設容錯策略（啟用、最多 3 次嘗試、初始退避 50ms、最大 500ms、20% Jitter、單次逾時 5000ms）。
     *
     * @return 預設 {@link ResiliencePolicy}
     */
    public static ResiliencePolicy defaultPolicy() {
        return new ResiliencePolicy(true, 3, 50L, 500L, 0.2d, 5_000L);
    }

    /**
     * 建立停用重試與逾時之直通策略（單次呼叫直接執行）。
     *
     * @return 直通 {@link ResiliencePolicy}
     */
    public static ResiliencePolicy disabled() {
        return new ResiliencePolicy(false, 1, 0L, 0L, 0.0d, 0L);
    }
}
