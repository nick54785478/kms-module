package com.kms.module.infrastructure.openbao.client;

import com.kms.module.application.shared.dto.provider.DataKeyGeneratedProviderResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;

/**
 * OpenBao Transit DataKey 生成與解包 API 內部客戶端介面。
 *
 * <p>封裝 {@code POST /v1/{mount}/datakey/plaintext/:name} 與
 * {@code POST /v1/{mount}/decrypt/:name} 之請求組裝、版本驗證與安全清零邏輯。
 */
public interface OpenBaoTransitDataKeyClient {

    /**
     * 呼叫 OpenBao Transit {@code /datakey/plaintext/:name} 產生一把 256-bit DEK。
     *
     * @param keyRef 外層 KEK 邏輯金鑰路徑
     * @return 含明文 DEK 與 {@code vault:vN:...} 密文 DEK 之 {@link DataKeyGeneratedProviderResult}
     */
    DataKeyGeneratedProviderResult generateDataKey(KeyRef keyRef);

    /**
     * 呼叫 OpenBao Transit {@code /decrypt/:name} 解開密文 DEK。
     *
     * @param keyRef       外層 KEK 邏輯金鑰路徑
     * @param keyVersion   包裹時之 KEK 版本號
     * @param encryptedDek OpenBao {@code vault:vN:...} UTF-8 位元組
     * @return 還原後之明文 DEK（呼叫端必清零）
     */
    SecretBytes decryptDataKey(KeyRef keyRef, int keyVersion, byte[] encryptedDek);
}
