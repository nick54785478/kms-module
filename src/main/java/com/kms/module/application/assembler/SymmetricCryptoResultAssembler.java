package com.kms.module.application.assembler;

import com.kms.module.application.shared.dto.crypto.CiphertextRewrappedResult;
import com.kms.module.application.shared.dto.crypto.DataDecryptedResult;
import com.kms.module.application.shared.dto.crypto.DataEncryptedResult;
import com.kms.module.application.shared.dto.provider.SymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricEncryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricRewrapProviderResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KmsCiphertextEnvelope;

/**
 * 對稱加解密應用層結果組裝器（Application Assembler）。
 *
 * <p>集中負責將底層引擎回應載體與 {@link KmsCiphertextEnvelope} 組裝為對外 DTO，
 * 確保所有 DTO 維持嚴格純資料載體（Pure Data Carrier）職責。
 */
public class SymmetricCryptoResultAssembler {

    /**
     * 將底層加密結果封裝為標準 {@code kms:v1:...} 格式並組裝 {@link DataEncryptedResult}。
     *
     * @param keyRef         邏輯金鑰路徑
     * @param providerResult 底層加密回應
     * @return {@link DataEncryptedResult}
     */
    public DataEncryptedResult toEncryptedResult(KeyRef keyRef, SymmetricEncryptProviderResult providerResult) {
        KmsCiphertextEnvelope envelope = KmsCiphertextEnvelope.create(
                providerResult.providerId(),
                keyRef,
                providerResult.keyVersion(),
                providerResult.rawCiphertext()
        );
        return new DataEncryptedResult(
                envelope.encode(),
                envelope.keyRef().canonicalKeyPath(),
                envelope.keyVersion(),
                envelope.providerId()
        );
    }

    /**
     * 將底層解密結果組裝為 {@link DataDecryptedResult}。
     *
     * @param keyRef         邏輯金鑰路徑
     * @param providerResult 底層解密回應
     * @return {@link DataDecryptedResult}
     */
    public DataDecryptedResult toDecryptedResult(KeyRef keyRef, SymmetricDecryptProviderResult providerResult) {
        return new DataDecryptedResult(
                providerResult.plaintext(),
                keyRef.canonicalKeyPath(),
                providerResult.keyVersion(),
                providerResult.providerId()
        );
    }

    /**
     * 將同金鑰原生 Rewrap 結果組裝為 {@link CiphertextRewrappedResult}（{@code plaintextExposed=false}）。
     *
     * @param keyRef             目標邏輯金鑰路徑
     * @param previousKeyVersion 原金鑰版本號
     * @param providerResult     底層重加密回應
     * @return {@link CiphertextRewrappedResult}
     */
    public CiphertextRewrappedResult toNativeRewrappedResult(
            KeyRef keyRef,
            int previousKeyVersion,
            SymmetricRewrapProviderResult providerResult
    ) {
        KmsCiphertextEnvelope newEnvelope = KmsCiphertextEnvelope.create(
                providerResult.providerId(),
                keyRef,
                providerResult.newKeyVersion(),
                providerResult.rawCiphertext()
        );
        return new CiphertextRewrappedResult(
                newEnvelope.encode(),
                newEnvelope.keyRef().canonicalKeyPath(),
                previousKeyVersion,
                newEnvelope.keyVersion(),
                newEnvelope.providerId(),
                false
        );
    }

    /**
     * 將跨金鑰受控重加密結果組裝為 {@link CiphertextRewrappedResult}（{@code plaintextExposed=true}）。
     *
     * @param targetKeyRef       目標邏輯金鑰路徑
     * @param previousKeyVersion 原金鑰版本號
     * @param encryptResult      目標金鑰加密回應
     * @return {@link CiphertextRewrappedResult}
     */
    public CiphertextRewrappedResult toCrossKeyRewrappedResult(
            KeyRef targetKeyRef,
            int previousKeyVersion,
            SymmetricEncryptProviderResult encryptResult
    ) {
        KmsCiphertextEnvelope newEnvelope = KmsCiphertextEnvelope.create(
                encryptResult.providerId(),
                targetKeyRef,
                encryptResult.keyVersion(),
                encryptResult.rawCiphertext()
        );
        return new CiphertextRewrappedResult(
                newEnvelope.encode(),
                newEnvelope.keyRef().canonicalKeyPath(),
                previousKeyVersion,
                newEnvelope.keyVersion(),
                newEnvelope.providerId(),
                true
        );
    }
}
