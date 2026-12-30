package com.kms.module.infrastructure.adapter.envelope;

import com.kms.module.application.port.out.clock.ClockProviderPort;
import com.kms.module.application.port.out.envelope.DekCacheProviderPort;
import com.kms.module.application.shared.dto.provider.DataKeyGeneratedProviderResult;
import com.kms.module.application.shared.security.DekCachePolicy;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.cache.CaffeineDekCacheEntry;
import com.kms.module.infrastructure.cache.ZeroizingCacheEntry;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * 基於共享 {@link ZeroizingCaffeineCache} 之 DEK 三維安全快取適配器（Outbound Adapter）。
 *
 * <p>統一使用 {@code "dek:v1:" + canonicalKeyPath} 作為快取鍵，確保與模組 01（{@code barrier.seal}）及
 * 模組 02（{@code key.rotate / updateConfig / trim / purge}）透過 {@code CacheCleanerPort} 自動聯動清零。
 */
public class CaffeineDekCacheProviderAdapter implements DekCacheProviderPort {

    private static final String DEK_CACHE_PREFIX = "dek:v1:";

    private final ZeroizingCaffeineCache cache;
    private final DekCachePolicy policy;
    private final ClockProviderPort clockProviderPort;

    /**
     * 建立 Caffeine DEK 三維安全快取適配器。
     *
     * @param cache             共享自動清零 Caffeine 快取
     * @param policy            DEK 三維安全快取策略
     * @param clockProviderPort 時間來源 Port
     */
    public CaffeineDekCacheProviderAdapter(
            ZeroizingCaffeineCache cache,
            DekCachePolicy policy,
            ClockProviderPort clockProviderPort
    ) {
        this.cache = Objects.requireNonNull(cache, "cache must not be null");
        this.policy = Objects.requireNonNull(policy, "policy must not be null");
        this.clockProviderPort = Objects.requireNonNull(clockProviderPort, "clockProviderPort must not be null");
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public Optional<DataKeyGeneratedProviderResult> acquireForEncrypt(KeyRef keyRef, int messageBytes) {
        if (!policy.enabled()) {
            return Optional.empty();
        }
        String cacheKey = toCacheKey(keyRef);
        ZeroizingCacheEntry rawEntry = cache.get(cacheKey);
        if (!(rawEntry instanceof CaffeineDekCacheEntry dekEntry)) {
            return Optional.empty();
        }
        long nowMs = clockProviderPort.nowEpochMillis();
        Optional<DataKeyGeneratedProviderResult> acquired = dekEntry.tryAcquire(
                nowMs,
                messageBytes,
                policy.maxMessages(),
                policy.maxBytes()
        );
        if (acquired.isEmpty()) {
            // 觸發 RemovalListener 同步清零過期或達配額上限之舊 DEK
            cache.invalidateByPrefix(cacheKey);
        }
        return acquired;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void storeForEncrypt(KeyRef keyRef, DataKeyGeneratedProviderResult dataKey, int initialMessageBytes) {
        if (!policy.enabled()) {
            return;
        }
        byte[] dekCopy = dataKey.plaintextDek().copyOut();
        try {
            SecretBytes cacheOwnedSecret = SecretBytes.fromBytes(dekCopy);
            long expiresAtMs = clockProviderPort.nowEpochMillis() + policy.ttl().toMillis();
            CaffeineDekCacheEntry entry = new CaffeineDekCacheEntry(
                    cacheOwnedSecret,
                    dataKey.encryptedDek(),
                    dataKey.keyVersion(),
                    dataKey.providerId(),
                    expiresAtMs,
                    1L,
                    initialMessageBytes
            );
            cache.put(toCacheKey(keyRef), entry);
        } finally {
            Arrays.fill(dekCopy, (byte) 0);
        }
    }

    private String toCacheKey(KeyRef keyRef) {
        return DEK_CACHE_PREFIX + keyRef.canonicalKeyPath();
    }
}
