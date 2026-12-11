package com.kms.module.application.port.out.cache;

/**
 * 本地安全快取清理器之 Outbound Port（遵循 {@code N + Ver + Port} 命名規範）。
 *
 * <p>
 * 當保險箱執行封存（{@code seal}）或模組優雅關閉時，由應用層透過本介面
 * 強制清空並清零（Zeroize）應用程式記憶體中所有快取的 DEK 與公鑰。
 */
public interface CacheCleanerPort {

    /**
     * 立即清除並清零（Zeroize）所有本地快取條目。
     */
    void clearAll();

    /**
     * 依金鑰路徑前綴清除並清零特定金鑰之快取條目。
     *
     * @param keyPrefix 金鑰路徑前綴
     */
    void invalidateByPrefix(String keyPrefix);
}
