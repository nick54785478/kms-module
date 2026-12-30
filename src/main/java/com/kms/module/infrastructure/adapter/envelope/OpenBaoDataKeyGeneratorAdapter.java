package com.kms.module.infrastructure.adapter.envelope;

import com.kms.module.infrastructure.adapter.routing.ResilientCallExecutorAdapter;
import com.kms.module.application.port.out.envelope.DataKeyGeneratorPort;
import com.kms.module.application.port.out.routing.ResilientCallExecutorPort;
import com.kms.module.application.shared.dto.provider.DataKeyGeneratedProviderResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.openbao.client.OpenBaoTransitDataKeyClient;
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
    private final ResilientCallExecutorPort resilientExecutor;

    /**
     * 建立 OpenBao DataKey 適配器（無重試直通模式）。
     *
     * @param dataKeyClient OpenBao Transit DataKey 客戶端
     */
    public OpenBaoDataKeyGeneratorAdapter(OpenBaoTransitDataKeyClient dataKeyClient) {
        this(dataKeyClient, ResilientCallExecutorAdapter.passThrough());
    }

    /**
     * 建立具容錯重試與逾時保護之 OpenBao DataKey 適配器。
     *
     * @param dataKeyClient     OpenBao Transit DataKey 客戶端
     * @param resilientExecutor 容錯執行器 Port
     */
    public OpenBaoDataKeyGeneratorAdapter(
            OpenBaoTransitDataKeyClient dataKeyClient,
            ResilientCallExecutorPort resilientExecutor
    ) {
        this.dataKeyClient = Objects.requireNonNull(dataKeyClient, "dataKeyClient must not be null");
        this.resilientExecutor = Objects.requireNonNull(resilientExecutor, "resilientExecutor must not be null");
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
        return resilientExecutor.execute(
                "openbao.transit.generateDataKey",
                () -> dataKeyClient.generateDataKey(keyRef)
        );
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public SecretBytes decryptDataKey(KeyRef keyRef, int keyVersion, byte[] encryptedDek) {
        return resilientExecutor.execute(
                "openbao.transit.decryptDataKey",
                () -> dataKeyClient.decryptDataKey(keyRef, keyVersion, encryptedDek)
        );
    }
}
