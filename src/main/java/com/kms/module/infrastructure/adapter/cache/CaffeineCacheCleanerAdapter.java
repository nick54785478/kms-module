package com.kms.module.infrastructure.adapter.cache;

import com.kms.module.application.port.out.cache.CacheCleanerPort;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import java.util.Objects;

/**
 * Caffeine 本地安全快取清理適配器（Outbound Adapter）。
 *
 * <p>實作應用層 {@link CacheCleanerPort}，當系統執行保險箱封存或金鑰狀態變更時，
 * 呼叫 {@link ZeroizingCaffeineCache} 清空並自動清零內部所有敏感快取條目。
 */
public class CaffeineCacheCleanerAdapter implements CacheCleanerPort {

    private final ZeroizingCaffeineCache zeroizingCaffeineCache;

    /**
     * 建立 Caffeine 快取清理適配器。
     *
     * @param zeroizingCaffeineCache 自動清零安全快取實例
     */
    public CaffeineCacheCleanerAdapter(ZeroizingCaffeineCache zeroizingCaffeineCache) {
        this.zeroizingCaffeineCache = Objects.requireNonNull(
                zeroizingCaffeineCache,
                "zeroizingCaffeineCache must not be null"
        );
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void clearAll() {
        zeroizingCaffeineCache.clearAll();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void invalidateByPrefix(String keyPrefix) {
        zeroizingCaffeineCache.invalidateByPrefix(keyPrefix);
    }
}
