package com.kms.module.application.shared.security;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import java.time.Duration;

/**
 * 信封加密 DEK 三維安全快取策略（Technical Value Object）。
 *
 * <p>同時控管三項密碼學安全上限：存活時間（{@code ttl}）、單一 DEK 最大加密訊息筆數（{@code maxMessages}）
 * 與單一 DEK 最大加密位元組總量（{@code maxBytes}），任一上限達標即強制換發新 DEK 並清零舊 DEK。
 *
 * @param enabled     是否啟用 DEK 快取（預設 {@code true}）
 * @param ttl         單一 DEK 最大存活時間（預設 5 分鐘）
 * @param maxMessages 單一 DEK 最大允許加密筆數（預設 1,000 筆）
 * @param maxBytes    單一 DEK 最大允許加密明文位元組總量（預設 64 MiB）
 */
public record DekCachePolicy(
        boolean enabled,
        Duration ttl,
        long maxMessages,
        long maxBytes
) {

    /**
     * 預設 DEK 快取 TTL（5 分鐘）。
     */
    public static final Duration DEFAULT_TTL = Duration.ofMinutes(5);

    /**
     * 預設單一 DEK 最大加密筆數（1,000 筆）。
     */
    public static final long DEFAULT_MAX_MESSAGES = 1_000L;

    /**
     * 預設單一 DEK 最大加密總量（64 MiB）。
     */
    public static final long DEFAULT_MAX_BYTES = 64L * 1024L * 1024L;

    /**
     * 建構期驗證三維上限數值合法性。
     *
     * @throws InvalidKmsArgumentException 當任一上限小於等於 0 或 {@code ttl} 為空時拋出
     */
    public DekCachePolicy {
        if (ttl == null || ttl.isZero() || ttl.isNegative()) {
            throw new InvalidKmsArgumentException("DEK cache ttl must be positive");
        }
        if (maxMessages <= 0) {
            throw new InvalidKmsArgumentException("DEK cache maxMessages must be positive");
        }
        if (maxBytes <= 0) {
            throw new InvalidKmsArgumentException("DEK cache maxBytes must be positive");
        }
    }

    /**
     * 取得建議預設 DEK 三維安全快取策略（啟用、5 分鐘、1,000 筆、64 MiB）。
     *
     * @return 預設 {@link DekCachePolicy}
     */
    public static DekCachePolicy defaultPolicy() {
        return new DekCachePolicy(true, DEFAULT_TTL, DEFAULT_MAX_MESSAGES, DEFAULT_MAX_BYTES);
    }

    /**
     * 取得停用快取策略（每次加密皆即時向底層引擎申請全新 DEK）。
     *
     * @return 停用快取之 {@link DekCachePolicy}
     */
    public static DekCachePolicy disabled() {
        return new DekCachePolicy(false, DEFAULT_TTL, DEFAULT_MAX_MESSAGES, DEFAULT_MAX_BYTES);
    }
}
