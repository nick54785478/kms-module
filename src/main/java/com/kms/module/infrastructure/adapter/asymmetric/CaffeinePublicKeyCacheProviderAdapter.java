package com.kms.module.infrastructure.adapter.asymmetric;

import com.kms.module.application.port.out.asymmetric.PublicKeyCacheProviderPort;
import com.kms.module.application.shared.dto.provider.AsymmetricPublicKeyProviderResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.infrastructure.cache.CaffeinePublicKeyCacheEntry;
import com.kms.module.infrastructure.cache.ZeroizingCacheEntry;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import java.util.Objects;
import java.util.Optional;

/**
 * 基於共享 {@link ZeroizingCaffeineCache} 之非對稱公鑰本地快取適配器（Outbound Adapter）。
 *
 * <p>統一採 {@code "pubkey:" + canonicalKeyPath + ":v" + version} 作為快取鍵，確保當模組 02
 * 變更版本門檻、裁剪舊版或清除金鑰，或模組 01 執行保險箱封存時，皆透過共享快取前綴失效機制即時清出。
 */
public class CaffeinePublicKeyCacheProviderAdapter implements PublicKeyCacheProviderPort {

    private static final String PUBKEY_PREFIX = "pubkey:";

    private final ZeroizingCaffeineCache cache;

    /**
     * 建立 Caffeine 公鑰快取適配器。
     *
     * @param cache 共享 Caffeine 快取實例
     */
    public CaffeinePublicKeyCacheProviderAdapter(ZeroizingCaffeineCache cache) {
        this.cache = Objects.requireNonNull(cache, "cache must not be null");
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public Optional<AsymmetricPublicKeyProviderResult> get(KeyRef keyRefWithVersion) {
        if (keyRefWithVersion == null || !keyRefWithVersion.hasVersion()) {
            return Optional.empty();
        }
        ZeroizingCacheEntry entry = cache.get(toCacheKey(keyRefWithVersion));
        if (entry instanceof CaffeinePublicKeyCacheEntry pubEntry) {
            return Optional.of(pubEntry.publicKey());
        }
        return Optional.empty();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void put(KeyRef keyRefWithVersion, AsymmetricPublicKeyProviderResult publicKey) {
        if (keyRefWithVersion == null || !keyRefWithVersion.hasVersion() || publicKey == null) {
            return;
        }
        cache.put(toCacheKey(keyRefWithVersion), new CaffeinePublicKeyCacheEntry(publicKey));
    }

    private String toCacheKey(KeyRef keyRefWithVersion) {
        return PUBKEY_PREFIX + keyRefWithVersion.canonicalKeyPath() + ":v" + keyRefWithVersion.version();
    }
}
