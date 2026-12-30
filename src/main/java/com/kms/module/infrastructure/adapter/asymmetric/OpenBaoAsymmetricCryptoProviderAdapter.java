package com.kms.module.infrastructure.adapter.asymmetric;

import com.kms.module.application.port.out.asymmetric.AsymmetricCryptoProviderPort;
import com.kms.module.application.shared.dto.provider.AsymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricPublicKeyProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricSignProviderResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.infrastructure.openbao.client.OpenBaoTransitAsymmetricClient;
import java.util.Objects;

/**
 * OpenBao Transit 非對稱簽章、公鑰查詢與私鑰解密適配器（Outbound Adapter，主力生產實作）。
 */
public class OpenBaoAsymmetricCryptoProviderAdapter implements AsymmetricCryptoProviderPort {

    /**
     * OpenBao 引擎固定識別名稱。
     */
    public static final String PROVIDER_ID = "openbao";

    private final OpenBaoTransitAsymmetricClient asymmetricClient;

    /**
     * 建立 OpenBao 非對稱引擎適配器。
     *
     * @param asymmetricClient OpenBao Transit 非對稱客戶端
     */
    public OpenBaoAsymmetricCryptoProviderAdapter(OpenBaoTransitAsymmetricClient asymmetricClient) {
        this.asymmetricClient = Objects.requireNonNull(asymmetricClient, "asymmetricClient must not be null");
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
        return asymmetricClient.sign(keyRef, data, prehashed);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public AsymmetricPublicKeyProviderResult getPublicKey(KeyRef keyRef) {
        return asymmetricClient.getPublicKey(keyRef);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public AsymmetricDecryptProviderResult asymmetricDecrypt(KeyRef keyRef, byte[] ciphertext) {
        return asymmetricClient.asymmetricDecrypt(keyRef, ciphertext);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public boolean verifyRemote(KeyRef keyRef, byte[] data, byte[] signature, boolean prehashed) {
        return asymmetricClient.verifyRemote(keyRef, data, signature, prehashed);
    }
}
