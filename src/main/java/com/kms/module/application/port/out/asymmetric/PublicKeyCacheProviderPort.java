package com.kms.module.application.port.out.asymmetric;

import com.kms.module.application.shared.dto.provider.AsymmetricPublicKeyProviderResult;
import com.kms.module.application.shared.security.KeyRef;
import java.util.Optional;

/**
 * 本地非對稱公鑰快取存取器 Outbound Port（遵循 {@code N + Ver + Port} 命名規範）。
 *
 * <p>底層共用 {@code ZeroizingCaffeineCache}（鍵格式 {@code pubkey:<keyRef>:v<version>}），
 * 當金鑰版本異動或保險箱封存時自動聯動失效。
 */
public interface PublicKeyCacheProviderPort {

    /**
     * 依明確含版本號之 {@link KeyRef} 查詢快取公鑰。
     *
     * @param keyRefWithVersion 含明確版本號之金鑰路徑
     * @return 命中時回傳公鑰載體，否則為空
     */
    Optional<AsymmetricPublicKeyProviderResult> get(KeyRef keyRefWithVersion);

    /**
     * 將指定版本公鑰寫入本地快取。
     *
     * @param keyRefWithVersion 含明確版本號之金鑰路徑
     * @param publicKey         標準化公鑰載體
     */
    void put(KeyRef keyRefWithVersion, AsymmetricPublicKeyProviderResult publicKey);
}
