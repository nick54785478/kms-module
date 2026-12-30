package com.kms.module.infrastructure.adapter.asymmetric;

import com.kms.module.application.port.out.asymmetric.AsymmetricCryptoProviderPort;
import com.kms.module.application.shared.dto.provider.AsymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricPublicKeyProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricSignProviderResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import java.util.Objects;

/**
 * 記憶體內非對稱簽章、公鑰查詢與私鑰解密適配器（Outbound Adapter）。
 */
public class InMemoryAsymmetricCryptoProviderAdapter implements AsymmetricCryptoProviderPort {

    /**
     * 記憶體引擎固定識別名稱。
     */
    public static final String PROVIDER_ID = "in-memory";

    private final InMemoryKeyStore keyStore;

    /**
     * 建立記憶體非對稱引擎適配器。
     *
     * @param keyStore 記憶體金鑰儲存庫
     */
    public InMemoryAsymmetricCryptoProviderAdapter(InMemoryKeyStore keyStore) {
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
    public AsymmetricSignProviderResult sign(KeyRef keyRef, byte[] data, boolean prehashed) {
        return keyStore.signAsymmetric(keyRef, data, prehashed);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public AsymmetricPublicKeyProviderResult getPublicKey(KeyRef keyRef) {
        return keyStore.getPublicKey(keyRef);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public AsymmetricDecryptProviderResult asymmetricDecrypt(KeyRef keyRef, byte[] ciphertext) {
        return keyStore.asymmetricDecrypt(keyRef, ciphertext);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public boolean verifyRemote(KeyRef keyRef, byte[] data, byte[] signature, boolean prehashed) {
        return keyStore.verifyAsymmetricRemote(keyRef, data, signature, prehashed);
    }
}
