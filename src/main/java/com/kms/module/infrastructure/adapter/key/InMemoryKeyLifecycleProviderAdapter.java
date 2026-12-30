package com.kms.module.infrastructure.adapter.key;

import com.kms.module.application.port.out.key.KeyLifecycleProviderPort;
import com.kms.module.application.shared.dto.provider.KeyProviderListGottenResult;
import com.kms.module.application.shared.dto.provider.KeyProviderMaterialResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import java.util.Objects;
import java.util.Optional;

/**
 * 記憶體內金鑰生命週期驅動適配器（Outbound Adapter，供本機零依賴開發與單元測試使用）。
 *
 * <p>實作應用層 {@link KeyLifecycleProviderPort}，委派操作至 {@link InMemoryKeyStore}。
 */
public class InMemoryKeyLifecycleProviderAdapter implements KeyLifecycleProviderPort {

    /**
     * 記憶體測試引擎固定識別名稱。
     */
    public static final String PROVIDER_ID = "in-memory";

    private final InMemoryKeyStore keyStore;

    /**
     * 建立記憶體金鑰生命週期適配器。
     *
     * @param keyStore 記憶體金鑰儲存庫
     */
    public InMemoryKeyLifecycleProviderAdapter(InMemoryKeyStore keyStore) {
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
    public KeyProviderMaterialResult createKey(KeyRef keyRef, KeySpec spec, boolean deletionAllowed) {
        return keyStore.createKey(keyRef, spec, deletionAllowed);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public Optional<KeyProviderMaterialResult> getKey(KeyRef keyRef) {
        return keyStore.getKey(keyRef);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyProviderListGottenResult listKeys(String prefixFilter) {
        return keyStore.listKeys(prefixFilter);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyProviderMaterialResult rotateKey(KeyRef keyRef) {
        return keyStore.rotateKey(keyRef);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyProviderMaterialResult updateKeyConfig(
            KeyRef keyRef,
            Integer minDecryptionVersion,
            Integer minEncryptionVersion,
            Boolean deletionAllowed
    ) {
        return keyStore.updateKeyConfig(keyRef, minDecryptionVersion, minEncryptionVersion, deletionAllowed);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyProviderMaterialResult trimOlderVersions(KeyRef keyRef, int minAvailableVersion) {
        return keyStore.trimOlderVersions(keyRef, minAvailableVersion);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void purgeKey(KeyRef keyRef) {
        keyStore.purgeKey(keyRef);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyProviderMaterialResult importKeyVersion(
            KeyRef keyRef,
            KeySpec spec,
            SecretBytes rawMaterial,
            boolean allowRotation
    ) {
        return keyStore.importKeyVersion(keyRef, spec, rawMaterial, allowRotation);
    }
}
