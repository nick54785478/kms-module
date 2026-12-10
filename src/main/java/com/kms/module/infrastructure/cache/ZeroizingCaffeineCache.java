package com.kms.module.infrastructure.cache;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.RemovalCause;
import java.time.Duration;
import java.util.Objects;

/**
 * 基於 Caffeine 之自動清零安全本地快取。
 *
 * <p>透由 Caffeine 內建之 {@code RemovalListener}（搭配同步執行 {@code Runnable::run}），
 * 確保任何快取項目在 TTL 過期、超過容量上限遭 LRU 驅逐、單筆刪除、前綴失效或全體清除時，
 * 都會立即同步呼叫 {@link ZeroizingCacheEntry#dispose()} 清零內部敏感位元組。
 */
public class ZeroizingCaffeineCache {

    private final Cache<String, ZeroizingCacheEntry> cache;

    /**
     * 建立自動清零安全快取實例。
     *
     * @param maxEntries 最大快取條目數（大於 0）
     * @param defaultTtl 預設條目存活時間（大於 0）
     */
    public ZeroizingCaffeineCache(long maxEntries, Duration defaultTtl) {
        if (maxEntries <= 0) {
            throw new IllegalArgumentException("maxEntries must be positive");
        }
        Objects.requireNonNull(defaultTtl, "defaultTtl must not be null");
        if (defaultTtl.isNegative() || defaultTtl.isZero()) {
            throw new IllegalArgumentException("defaultTtl must be positive");
        }

        this.cache = Caffeine.newBuilder()
                .maximumSize(maxEntries)
                .expireAfterWrite(defaultTtl)
                .executor(Runnable::run)
                .removalListener((String key, ZeroizingCacheEntry entry, RemovalCause cause) -> {
                    if (entry != null) {
                        entry.dispose();
                    }
                })
                .build();
    }

    /**
     * 寫入一筆可清零快取條目。
     *
     * @param key   快取鍵，不可為 {@code null}
     * @param entry 可清零快取條目，不可為 {@code null}
     */
    public void put(String key, ZeroizingCacheEntry entry) {
        Objects.requireNonNull(key, "key must not be null");
        Objects.requireNonNull(entry, "entry must not be null");
        cache.put(key, entry);
    }

    /**
     * 讀取快取條目。
     *
     * @param key 快取鍵
     * @return 命中之條目，未命中或已過期則回傳 {@code null}
     */
    public ZeroizingCacheEntry get(String key) {
        Objects.requireNonNull(key, "key must not be null");
        return cache.getIfPresent(key);
    }

    /**
     * 依鍵值前綴批次失效條目並同步觸發清零。
     *
     * @param prefix 鍵值前綴
     */
    public void invalidateByPrefix(String prefix) {
        Objects.requireNonNull(prefix, "prefix must not be null");
        cache.asMap().keySet().stream()
                .filter(k -> k.startsWith(prefix))
                .forEach(cache::invalidate);
        cache.cleanUp();
    }

    /**
     * 清除所有快取條目並同步觸發所有條目之 {@link ZeroizingCacheEntry#dispose()}。
     */
    public void clearAll() {
        cache.invalidateAll();
        cache.cleanUp();
    }

    /**
     * 取得目前估計快取條目數（主要供監控與測試使用）。
     *
     * @return 估計條目數
     */
    public long estimatedSize() {
        cache.cleanUp();
        return cache.estimatedSize();
    }
}
