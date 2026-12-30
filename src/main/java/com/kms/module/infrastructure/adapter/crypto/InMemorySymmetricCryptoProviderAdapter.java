package com.kms.module.infrastructure.adapter.crypto;

import com.kms.module.application.port.out.crypto.SymmetricCryptoProviderPort;
import com.kms.module.application.shared.dto.provider.SymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricEncryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricRewrapProviderResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import java.util.Objects;

/**
 * 記憶體內對稱加解密引擎驅動適配器（Outbound Adapter，供本機零依賴開發與單元測試使用）。
 */
public class InMemorySymmetricCryptoProviderAdapter implements SymmetricCryptoProviderPort {

    /**
     * 記憶體引擎固定識別名稱。
     */
    public static final String PROVIDER_ID = "in-memory";

    private final InMemoryKeyStore keyStore;

    /**
     * 建立記憶體對稱加解密適配器。
     *
     * @param keyStore 記憶體金鑰儲存庫
     */
    public InMemorySymmetricCryptoProviderAdapter(InMemoryKeyStore keyStore) {
        this.keyStore = Objects.requireNonNull(keyStore, "keyStore must not be null");
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public String providerId() {
        return PROVIDER_ID;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public SymmetricEncryptProviderResult encrypt(KeyRef keyRef, SecretBytes plaintext, byte[] associatedData) {
        return keyStore.encryptSymmetric(keyRef, plaintext, associatedData);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public SymmetricDecryptProviderResult decrypt(
            KeyRef keyRef,
            int keyVersion,
            byte[] rawCiphertext,
            byte[] associatedData
    ) {
        return keyStore.decryptSymmetric(keyRef, keyVersion, rawCiphertext, associatedData);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public SymmetricRewrapProviderResult rewrap(
            KeyRef keyRef,
            int sourceKeyVersion,
            byte[] rawCiphertext,
            byte[] associatedData
    ) {
        return keyStore.rewrapSymmetric(keyRef, sourceKeyVersion, rawCiphertext, associatedData);
    }
}
