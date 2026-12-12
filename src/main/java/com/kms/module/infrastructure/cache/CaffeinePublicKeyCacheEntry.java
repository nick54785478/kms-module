package com.kms.module.infrastructure.cache;

import com.kms.module.application.shared.dto.provider.AsymmetricPublicKeyProviderResult;
import java.util.Objects;

/**
 * 存放於共享 {@link ZeroizingCaffeineCache} 之非對稱公鑰快取條目。
 *
 * <p>公鑰為公開非機密資訊，{@link #dispose()} 無須清零機密位元組；透過存放於共享快取並採
 * {@code "pubkey:" + keyRef + ":v" + version} 命名，得以在金鑰版本停用、裁剪或保險箱封存時自動聯動失效。
 */
public class CaffeinePublicKeyCacheEntry implements ZeroizingCacheEntry {

    private final AsymmetricPublicKeyProviderResult publicKey;

    /**
     * 建立公鑰快取條目。
     *
     * @param publicKey 標準化公鑰載體
     */
    public CaffeinePublicKeyCacheEntry(AsymmetricPublicKeyProviderResult publicKey) {
        this.publicKey = Objects.requireNonNull(publicKey, "publicKey must not be null");
    }

    /**
     * 取得快取之標準化公鑰載體。
     *
     * @return {@link AsymmetricPublicKeyProviderResult}
     */
    public AsymmetricPublicKeyProviderResult publicKey() {
        return publicKey;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void dispose() {
        // Public key material is non-secret; no memory zeroization required on eviction.
    }
}
