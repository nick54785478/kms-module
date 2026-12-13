package com.kms.module.infrastructure.openbao.client;

import com.kms.module.application.shared.dto.provider.AsymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricPublicKeyProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricSignProviderResult;
import com.kms.module.application.shared.security.KeyRef;

/**
 * OpenBao Transit 非對稱簽章、公鑰讀取與非對稱私鑰解密內部客戶端介面。
 */
public interface OpenBaoTransitAsymmetricClient {

    /**
     * 呼叫 OpenBao Transit {@code POST /v1/{mount}/sign/:name} 執行私鑰簽章。
     *
     * @param keyRef    簽章金鑰邏輯路徑
     * @param data      待簽章資料或摘要
     * @param prehashed 是否為預雜湊摘要
     * @return {@link AsymmetricSignProviderResult}
     */
    AsymmetricSignProviderResult sign(KeyRef keyRef, byte[] data, boolean prehashed);

    /**
     * 呼叫 OpenBao Transit {@code GET /v1/{mount}/keys/:name} 讀取並正規化標準 X.509 PEM/DER 公鑰。
     *
     * @param keyRef 非對稱金鑰路徑（可選含版本號）
     * @return {@link AsymmetricPublicKeyProviderResult}
     */
    AsymmetricPublicKeyProviderResult getPublicKey(KeyRef keyRef);

    /**
     * 呼叫 OpenBao Transit {@code POST /v1/{mount}/decrypt/:name} 執行 RSA-OAEP 私鑰解密。
     *
     * @param keyRef     非對稱解密金鑰路徑（可選含版本號）
     * @param ciphertext 經 RSA 公鑰加密之密文位元組
     * @return {@link AsymmetricDecryptProviderResult}
     */
    AsymmetricDecryptProviderResult asymmetricDecrypt(KeyRef keyRef, byte[] ciphertext);

    /**
     * 呼叫 OpenBao Transit {@code POST /v1/{mount}/verify/:name} 執行遠端降級驗章。
     *
     * @param keyRef    驗證金鑰路徑（含版本號）
     * @param data      待驗證資料或摘要
     * @param signature 數位簽章位元組
     * @param prehashed 是否為預雜湊摘要
     * @return 驗章結果
     */
    boolean verifyRemote(KeyRef keyRef, byte[] data, byte[] signature, boolean prehashed);
}
