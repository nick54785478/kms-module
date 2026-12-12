package com.kms.module.application.assembler;

import com.kms.module.application.shared.dto.mac.MacSignedResult;
import com.kms.module.application.shared.dto.mac.MacVerifiedResult;
import com.kms.module.application.shared.dto.mac.RandomBytesGeneratedResult;
import com.kms.module.application.shared.dto.provider.MacSignProviderResult;
import com.kms.module.application.shared.dto.provider.MacVerifyProviderResult;
import com.kms.module.application.shared.dto.provider.RandomBytesProviderResult;
import com.kms.module.application.shared.security.KeyRef;

/**
 * 訊息驗證碼與安全隨機數應用層結果組裝器（Application Assembler）。
 */
public class MacAndRandomResultAssembler {

    /**
     * 組裝 HMAC 計算結果 DTO。
     *
     * @param keyRef         邏輯金鑰路徑
     * @param providerResult 底層計算回應
     * @return {@link MacSignedResult}
     */
    public MacSignedResult toMacSignedResult(KeyRef keyRef, MacSignProviderResult providerResult) {
        return new MacSignedResult(
                providerResult.mac(),
                keyRef.canonicalKeyPath(),
                providerResult.keyVersion(),
                providerResult.algorithm(),
                providerResult.providerId()
        );
    }

    /**
     * 組裝 HMAC 驗證結果 DTO。
     *
     * @param keyRef         邏輯金鑰路徑
     * @param providerResult 底層驗證回應
     * @return {@link MacVerifiedResult}
     */
    public MacVerifiedResult toMacVerifiedResult(KeyRef keyRef, MacVerifyProviderResult providerResult) {
        return new MacVerifiedResult(
                providerResult.valid(),
                keyRef.canonicalKeyPath(),
                providerResult.keyVersion(),
                providerResult.algorithm(),
                providerResult.providerId()
        );
    }

    /**
     * 組裝安全隨機數產生結果 DTO。
     *
     * @param lengthBytes    請求長度
     * @param providerResult 底層隨機數回應
     * @return {@link RandomBytesGeneratedResult}
     */
    public RandomBytesGeneratedResult toRandomBytesResult(int lengthBytes, RandomBytesProviderResult providerResult) {
        return new RandomBytesGeneratedResult(
                providerResult.randomBytes(),
                lengthBytes,
                providerResult.entropySource(),
                providerResult.providerId()
        );
    }
}
