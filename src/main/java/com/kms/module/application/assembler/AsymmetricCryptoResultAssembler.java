package com.kms.module.application.assembler;

import com.kms.module.application.shared.dto.asymmetric.AsymmetricDataDecryptedResult;
import com.kms.module.application.shared.dto.asymmetric.DataSignedResult;
import com.kms.module.application.shared.dto.asymmetric.SignatureVerifiedResult;
import com.kms.module.application.shared.dto.provider.AsymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricPublicKeyProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricSignProviderResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.view.asymmetric.PublicKeyGottenView;

/**
 * 非對稱加密與簽章應用層結果組裝器（Application Assembler）。
 */
public class AsymmetricCryptoResultAssembler {

    /**
     * 組裝數位簽章結果 DTO。
     *
     * @param keyRef         邏輯金鑰路徑
     * @param providerResult 底層簽章回應
     * @return {@link DataSignedResult}
     */
    public DataSignedResult toSignedResult(KeyRef keyRef, AsymmetricSignProviderResult providerResult) {
        return new DataSignedResult(
                providerResult.signature(),
                keyRef.canonicalKeyPath(),
                providerResult.keyVersion(),
                providerResult.algorithm(),
                providerResult.providerId()
        );
    }

    /**
     * 組裝數位簽章驗證結果 DTO。
     *
     * @param keyRef       邏輯金鑰路徑
     * @param publicKey    驗章所用公鑰中繼載體
     * @param valid        簽章是否有效
     * @param cacheHit     是否命中本地公鑰快取
     * @return {@link SignatureVerifiedResult}
     */
    public SignatureVerifiedResult toVerifiedResult(
            KeyRef keyRef,
            AsymmetricPublicKeyProviderResult publicKey,
            boolean valid,
            boolean cacheHit
    ) {
        return new SignatureVerifiedResult(
                valid,
                keyRef.canonicalKeyPath(),
                publicKey.keyVersion(),
                publicKey.algorithm(),
                publicKey.providerId(),
                cacheHit
        );
    }

    /**
     * 組裝非對稱公鑰查詢投影視圖。
     *
     * @param keyRef    邏輯金鑰路徑
     * @param publicKey 底層公鑰載體
     * @param cacheHit  是否命中本地快取
     * @return {@link PublicKeyGottenView}
     */
    public PublicKeyGottenView toPublicKeyView(
            KeyRef keyRef,
            AsymmetricPublicKeyProviderResult publicKey,
            boolean cacheHit
    ) {
        return new PublicKeyGottenView(
                keyRef.canonicalKeyPath(),
                publicKey.keyVersion(),
                publicKey.algorithm(),
                publicKey.purpose(),
                publicKey.pem(),
                publicKey.der(),
                publicKey.providerId(),
                cacheHit
        );
    }

    /**
     * 組裝非對稱私鑰解密結果 DTO。
     *
     * @param keyRef         邏輯金鑰路徑
     * @param providerResult 底層解密回應
     * @return {@link AsymmetricDataDecryptedResult}
     */
    public AsymmetricDataDecryptedResult toDecryptedResult(
            KeyRef keyRef,
            AsymmetricDecryptProviderResult providerResult
    ) {
        return new AsymmetricDataDecryptedResult(
                providerResult.plaintext(),
                keyRef.canonicalKeyPath(),
                providerResult.keyVersion(),
                providerResult.algorithm(),
                providerResult.providerId()
        );
    }
}
