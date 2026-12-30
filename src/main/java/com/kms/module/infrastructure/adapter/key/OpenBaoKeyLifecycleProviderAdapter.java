package com.kms.module.infrastructure.adapter.key;

import com.kms.module.application.port.out.key.KeyLifecycleProviderPort;
import com.kms.module.application.shared.dto.provider.KeyProviderListGottenResult;
import com.kms.module.application.shared.dto.provider.KeyProviderMaterialResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.openbao.client.OpenBaoTransitKeyClient;
import java.util.Objects;
import java.util.Optional;

/**
 * OpenBao Transit 金鑰生命週期驅動適配器（Outbound Adapter，主力生產實作）。
 *
 * <p>實作應用層 {@link KeyLifecycleProviderPort}，協調並委派操作至 {@link OpenBaoTransitKeyClient}。
 */
public class OpenBaoKeyLifecycleProviderAdapter implements KeyLifecycleProviderPort {

    /**
     * OpenBao 引擎固定識別名稱。
     */
    public static final String PROVIDER_ID = "openbao";

    private final OpenBaoTransitKeyClient transitKeyClient;

    /**
     * 建立 OpenBao 金鑰生命週期適配器。
     *
     * @param transitKeyClient OpenBao Transit 金鑰 API 客戶端
     */
    public OpenBaoKeyLifecycleProviderAdapter(OpenBaoTransitKeyClient transitKeyClient) {
        this.transitKeyClient = Objects.requireNonNull(transitKeyClient, "transitKeyClient must not be null");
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
        return transitKeyClient.createKey(keyRef, spec, deletionAllowed);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public Optional<KeyProviderMaterialResult> getKey(KeyRef keyRef) {
        return transitKeyClient.getKey(keyRef);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyProviderListGottenResult listKeys(String prefixFilter) {
        return transitKeyClient.listKeys(prefixFilter);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyProviderMaterialResult rotateKey(KeyRef keyRef) {
        return transitKeyClient.rotateKey(keyRef);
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
        return transitKeyClient.updateKeyConfig(keyRef, minDecryptionVersion, minEncryptionVersion, deletionAllowed);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyProviderMaterialResult trimOlderVersions(KeyRef keyRef, int minAvailableVersion) {
        return transitKeyClient.trimOlderVersions(keyRef, minAvailableVersion);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void purgeKey(KeyRef keyRef) {
        transitKeyClient.purgeKey(keyRef);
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
        return transitKeyClient.importKeyVersion(keyRef, spec, rawMaterial, allowRotation);
    }
}
