package com.kms.module.infrastructure.cache;

/**
 * 可清零快取條目契約。
 *
 * <p>凡儲存於 {@link ZeroizingCaffeineCache} 之敏感條目（如快取 DEK 或公鑰）皆須實作此介面，
 * 以確保在過期、LRU 驅逐、前綴失效或系統封存時自動觸發敏感記憶體清零。
 */
public interface ZeroizingCacheEntry {

    /**
     * 釋放並清零此條目所持有的敏感記憶體資源（須具備冪等性）。
     */
    void dispose();
}
