package com.kms.module.application.shared.dto.provider;

import com.kms.module.application.shared.security.SecretBytes;

/**
 * 底層引擎安全隨機數產生回應純資料載體（Pure Data Carrier）。
 *
 * @param randomBytes   安全隨機位元組載體
 * @param entropySource 實際使用之熵源識別
 * @param providerId    底層引擎識別名稱
 */
public record RandomBytesProviderResult(
        SecretBytes randomBytes,
        String entropySource,
        String providerId
) {
}
