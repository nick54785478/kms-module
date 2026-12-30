package com.kms.module.infrastructure.adapter.barrier;

import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderRekeyedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderStatusGottenResult;
import com.kms.module.application.port.out.barrier.BarrierProviderPort;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import java.util.Objects;

/**
 * 記憶體內金鑰保險箱驅動適配器（Outbound Adapter，供本機零依賴開發與單元測試使用）。
 *
 * <p>實作應用層 {@link BarrierProviderPort}，委派操作至 {@link InMemoryBarrierStore}。
 */
public class InMemoryBarrierProviderAdapter implements BarrierProviderPort {

    /**
     * 記憶體測試引擎固定識別名稱。
     */
    public static final String PROVIDER_ID = "in-memory";

    private final InMemoryBarrierStore barrierStore;

    /**
     * 建立記憶體保險箱適配器。
     *
     * @param barrierStore 記憶體保險箱儲存庫
     */
    public InMemoryBarrierProviderAdapter(InMemoryBarrierStore barrierStore) {
        this.barrierStore = Objects.requireNonNull(barrierStore, "barrierStore must not be null");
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
        return barrierStore.initialize(secretShares, secretThreshold);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public BarrierProviderStatusGottenResult unseal(SecretBytes keyShare) {
        return barrierStore.unseal(keyShare);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void seal() {
        barrierStore.seal();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public BarrierProviderRekeyedResult rekey(int secretShares, int secretThreshold) {
        return barrierStore.rekey(secretShares, secretThreshold);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public BarrierProviderStatusGottenResult getStatus() {
        return barrierStore.getStatus();
    }
}
