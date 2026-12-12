package com.kms.module.application.port.out.asymmetric;

import com.kms.module.application.shared.dto.provider.AsymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricPublicKeyProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricSignProviderResult;
import com.kms.module.application.shared.security.KeyRef;

/**
 * 底層非對稱簽章、公鑰查詢與私鑰解密引擎驅動 Outbound Port（遵循 {@code N + Ver + Port} 命名規範）。
 */
public interface AsymmetricCryptoProviderPort {

    /**
     * 取得底層引擎識別名稱（例如 {@code openbao} 或 {@code in-memory}）。
     *
     * @return 引擎識別名稱
     */
    String providerId();

    /**
     * 委派底層引擎使用私鑰對資料進行數位簽章。
     *
     * @param keyRef    簽章金鑰邏輯路徑
     * @param data      待簽章資料或摘要
     * @param prehashed 是否為預雜湊摘要
     * @return {@link AsymmetricSignProviderResult}
     */
    AsymmetricSignProviderResult sign(KeyRef keyRef, byte[] data, boolean prehashed);

    /**
     * 向底層引擎讀取指定版本（或最新版本）之標準化 X.509 公鑰。
     *
     * @param keyRef 非對稱金鑰路徑（可選含版本號）
     * @return {@link AsymmetricPublicKeyProviderResult}
     */
    AsymmetricPublicKeyProviderResult getPublicKey(KeyRef keyRef);

    /**
     * 委派底層引擎使用私鑰執行非對稱解密（RSA-OAEP-SHA256）。
     *
     * @param keyRef     非對稱解密金鑰路徑（可選含版本號）
     * @param ciphertext 經公鑰加密後之密文位元組
     * @return {@link AsymmetricDecryptProviderResult}
     */
    AsymmetricDecryptProviderResult asymmetricDecrypt(KeyRef keyRef, byte[] ciphertext);

    /**
     * 遠端引擎降級驗章（僅供本地不支援之罕見預雜湊組合如 prehashed RSA-PSS 使用）。
     *
     * @param keyRef    驗證金鑰路徑
     * @param data      待驗證資料或摘要
     * @param signature 數位簽章位元組
     * @param prehashed 是否為預雜湊摘要
     * @return 簽章是否有效
     */
    boolean verifyRemote(KeyRef keyRef, byte[] data, byte[] signature, boolean prehashed);
}
