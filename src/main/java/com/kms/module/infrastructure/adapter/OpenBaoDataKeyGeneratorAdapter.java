package com.kms.module.infrastructure.adapter;

import com.kms.module.application.port.out.envelope.DataKeyGeneratorPort;
import com.kms.module.application.shared.dto.provider.DataKeyGeneratedProviderResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.openbao.OpenBaoTransitDataKeyClient;
import java.util.Objects;

/**
 * OpenBao Transit 資料金鑰（DataKey）生成與解包適配器（Outbound Adapter，主力生產實作）。
 */
public class OpenBaoDataKeyGeneratorAdapter implements DataKeyGeneratorPort {

    /**
     * OpenBao 引擎固定識別名稱。
     */
    public static final String PROVIDER_ID = "openbao";

    private final OpenBaoTransitDataKeyClient dataKeyClient;

    /**
     * 建立 OpenBao DataKey 適配器。
     *
     * @param dataKeyClient OpenBao Transit DataKey 客戶端
     */
    public OpenBaoDataKeyGeneratorAdapter(OpenBaoTransitDataKeyClient dataKeyClient) {
        this.dataKeyClient = Objects.requireNonNull(dataKeyClient, "dataKeyClient must not be null");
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
        return dataKeyClient.generateDataKey(keyRef);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public SecretBytes decryptDataKey(KeyRef keyRef, int keyVersion, byte[] encryptedDek) {
        return dataKeyClient.decryptDataKey(keyRef, keyVersion, encryptedDek);
    }
}
