package com.kms.module.application.port.out.crypto;

import com.kms.module.application.shared.dto.provider.SymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricEncryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricRewrapProviderResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;

/**
 * 底層對稱加解密與重加密引擎驅動之 Outbound Port（遵循 {@code N + Ver + Port} 命名規範）。
 *
 * <p>僅收發純 Java 領域無關型別（{@link KeyRef}、{@link SecretBytes}、位元組陣列與純 DTO），
 * 由 Infrastructure Layer 的 OpenBao 或 InMemory Adapter 實作。
 */
public interface SymmetricCryptoProviderPort {

    /**
     * 取得底層引擎識別名稱（例如 {@code openbao} 或 {@code in-memory}）。
     *
     * @return 引擎識別名稱
     */
    String providerId();

    /**
     * 指示底層引擎之原生 {@link #rewrap} 端點是否支援帶非空 {@code associatedData}（AAD）之密文。
     *
     * <p>例如 OpenBao 2.6.6 之 {@code /v1/transit/rewrap/:name} 尚未支援 {@code associated_data} 參數，
     * 此時回傳 {@code false}，讓應用層於有 AAD 時自動採受控記憶體重加密並於 {@code finally} 清零。
     *
     * @return 若原生 Rewrap 支援非空 AAD 則回傳 {@code true}
     */
    default boolean supportsNativeAadRewrap() {
        return true;
    }

    /**
     * 使用目標金鑰最新版本執行對稱 AEAD 加密。
     *
     * @param keyRef         邏輯金鑰路徑
     * @param plaintext      待加密明文敏感位元組
     * @param associatedData 確定性序列化之 AAD 位元組
     * @return 底層加密結果
     */
    SymmetricEncryptProviderResult encrypt(KeyRef keyRef, SecretBytes plaintext, byte[] associatedData);

    /**
     * 使用指定金鑰與版本執行對稱 AEAD 解密。
     *
     * @param keyRef         邏輯金鑰路徑
     * @param keyVersion     密文標記之金鑰版本號
     * @param rawCiphertext  底層引擎原始密文負載
     * @param associatedData 確定性序列化之 AAD 位元組
     * @return 底層解密結果
     */
    SymmetricDecryptProviderResult decrypt(
            KeyRef keyRef,
            int keyVersion,
            byte[] rawCiphertext,
            byte[] associatedData
    );

    /**
     * 在底層引擎內部將同金鑰舊版密文重加密為最新版本（OpenBao 端全程不暴露明文）。
     *
     * @param keyRef           邏輯金鑰路徑
     * @param sourceKeyVersion 原密文版本號
     * @param rawCiphertext    原底層引擎原始密文負載
     * @param associatedData   確定性序列化之 AAD 位元組
     * @return 底層重加密結果
     */
    SymmetricRewrapProviderResult rewrap(
            KeyRef keyRef,
            int sourceKeyVersion,
            byte[] rawCiphertext,
            byte[] associatedData
    );
}
