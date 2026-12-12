package com.kms.module.application.assembler;

import com.kms.module.application.shared.dto.envelope.DataOpenedResult;
import com.kms.module.application.shared.dto.envelope.DataSealedResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;

/**
 * 信封加密應用層結果組裝器（Application Assembler）。
 *
 * <p>集中負責組裝 {@link DataSealedResult} 與 {@link DataOpenedResult}，
 * 確保所有 DTO 維持嚴格純資料載體職責。
 */
public class EnvelopeCryptoResultAssembler {

    /**
     * 組裝單筆信封加密結果 DTO。
     *
     * @param encodedCiphertext 標準 {@code kms:v1:...} 信封密文字串
     * @param keyRef            外層 KEK 邏輯金鑰路徑
     * @param keyVersion        KEK 版本號
     * @param providerId        底層引擎識別名稱
     * @param dekCacheHit       是否命中 DEK 快取
     * @return {@link DataSealedResult}
     */
    public DataSealedResult toSealedResult(
            String encodedCiphertext,
            KeyRef keyRef,
            int keyVersion,
            String providerId,
            boolean dekCacheHit
    ) {
        return new DataSealedResult(
                encodedCiphertext,
                keyRef.canonicalKeyPath(),
                keyVersion,
                providerId,
                dekCacheHit
        );
    }

    /**
     * 組裝單筆信封解密結果 DTO。
     *
     * @param plaintext  解密還原之明文敏感位元組
     * @param keyRef     外層 KEK 邏輯金鑰路徑
     * @param keyVersion KEK 版本號
     * @param providerId 底層引擎識別名稱
     * @return {@link DataOpenedResult}
     */
    public DataOpenedResult toOpenedResult(
            SecretBytes plaintext,
            KeyRef keyRef,
            int keyVersion,
            String providerId
    ) {
        return new DataOpenedResult(
                plaintext,
                keyRef.canonicalKeyPath(),
                keyVersion,
                providerId
        );
    }
}
