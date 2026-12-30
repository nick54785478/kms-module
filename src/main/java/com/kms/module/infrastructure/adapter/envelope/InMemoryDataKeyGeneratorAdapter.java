package com.kms.module.infrastructure.adapter.envelope;

import com.kms.module.application.port.out.envelope.DataKeyGeneratorPort;
import com.kms.module.application.shared.dto.provider.DataKeyGeneratedProviderResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import java.util.Objects;

/**
 * 記憶體內資料金鑰（DataKey）生成與解包適配器（Outbound Adapter）。
 */
public class InMemoryDataKeyGeneratorAdapter implements DataKeyGeneratorPort {

    /**
     * 記憶體引擎固定識別名稱。
     */
    public static final String PROVIDER_ID = "in-memory";

    private final InMemoryKeyStore keyStore;

    /**
     * 建立記憶體 DataKey 適配器。
     *
     * @param keyStore 記憶體金鑰儲存庫
     */
    public InMemoryDataKeyGeneratorAdapter(InMemoryKeyStore keyStore) {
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
    public DataKeyGeneratedProviderResult generateDataKey(KeyRef keyRef) {
        return keyStore.generateDataKey(keyRef);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public SecretBytes decryptDataKey(KeyRef keyRef, int keyVersion, byte[] encryptedDek) {
        return keyStore.decryptDataKey(keyRef, keyVersion, encryptedDek);
    }
}
