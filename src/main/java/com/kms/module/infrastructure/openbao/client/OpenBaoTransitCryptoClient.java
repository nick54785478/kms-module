package com.kms.module.infrastructure.openbao.client;

import com.kms.module.application.shared.dto.provider.SymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricEncryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricRewrapProviderResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;

/**
 * OpenBao Transit 對稱加解密與重加密 API 內部客戶端介面。
 *
 * <p>封裝 {@code /v1/{mount}/encrypt/:name}、{@code /v1/{mount}/decrypt/:name} 與
 * {@code /v1/{mount}/rewrap/:name} 之 HTTP 請求組裝、{@code vault:vN:...} 版本解析與異常轉換。
 */
public interface OpenBaoTransitCryptoClient {

    /**
     * 呼叫 OpenBao Transit {@code /encrypt/:name} 執行對稱 AEAD 加密。
     *
     * @param keyRef         邏輯金鑰路徑
     * @param plaintext      待加密明文敏感位元組
     * @param associatedData 確定性 AAD 位元組
     * @return {@link SymmetricEncryptProviderResult}
     */
    SymmetricEncryptProviderResult encrypt(KeyRef keyRef, SecretBytes plaintext, byte[] associatedData);

    /**
     * 呼叫 OpenBao Transit {@code /decrypt/:name} 執行對稱 AEAD 解密。
     *
     * @param keyRef         邏輯金鑰路徑
     * @param keyVersion     密文外層標記之金鑰版本號
     * @param rawCiphertext  OpenBao 原生 {@code vault:vN:...} UTF-8 位元組
     * @param associatedData 確定性 AAD 位元組
     * @return {@link SymmetricDecryptProviderResult}
     */
    SymmetricDecryptProviderResult decrypt(
            KeyRef keyRef,
            int keyVersion,
            byte[] rawCiphertext,
            byte[] associatedData
    );

    /**
     * 呼叫 OpenBao Transit {@code /rewrap/:name} 於引擎端無明文升級密文至最新版本。
     *
     * @param keyRef         邏輯金鑰路徑
     * @param rawCiphertext  原 OpenBao {@code vault:vN:...} UTF-8 位元組
     * @param associatedData 確定性 AAD 位元組
     * @return {@link SymmetricRewrapProviderResult}
     */
    SymmetricRewrapProviderResult rewrap(KeyRef keyRef, byte[] rawCiphertext, byte[] associatedData);
}
