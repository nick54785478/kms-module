package com.kms.module.infrastructure.adapter.barrier;

import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderRekeyedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderStatusGottenResult;
import com.kms.module.application.port.out.barrier.BarrierProviderPort;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.openbao.client.OpenBaoSysClient;
import java.util.Objects;

/**
 * OpenBao 金鑰保險箱驅動適配器（Outbound Adapter）。
 *
 * <p>實作應用層 {@link BarrierProviderPort}，作為基礎設施層對外出口，
 * 協調並委派實際呼叫至 {@link OpenBaoSysClient}。
 */
public class OpenBaoBarrierProviderAdapter implements BarrierProviderPort {

    /**
     * OpenBao 引擎固定識別名稱。
     */
    public static final String PROVIDER_ID = "openbao";

    private final OpenBaoSysClient openBaoSysClient;

    /**
     * 建立 OpenBao 保險箱適配器。
     *
     * @param openBaoSysClient OpenBao 系統 API 客戶端
     */
    public OpenBaoBarrierProviderAdapter(OpenBaoSysClient openBaoSysClient) {
        this.openBaoSysClient = Objects.requireNonNull(openBaoSysClient, "openBaoSysClient must not be null");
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
    public BarrierProviderInitializedResult initialize(int secretShares, int secretThreshold) {
        return openBaoSysClient.initialize(secretShares, secretThreshold);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public BarrierProviderStatusGottenResult unseal(SecretBytes keyShare) {
        return openBaoSysClient.unseal(keyShare);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void seal() {
        openBaoSysClient.seal();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public BarrierProviderRekeyedResult rekey(int secretShares, int secretThreshold) {
        return openBaoSysClient.rekey(secretShares, secretThreshold);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public BarrierProviderStatusGottenResult getStatus() {
        return openBaoSysClient.getStatus();
    }
}
