package com.kms.module.infrastructure.adapter.mac;

import com.kms.module.application.port.out.mac.MacAndRandomProviderPort;
import com.kms.module.application.shared.dto.provider.MacSignProviderResult;
import com.kms.module.application.shared.dto.provider.MacVerifyProviderResult;
import com.kms.module.application.shared.dto.provider.RandomBytesProviderResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import java.util.Objects;

/**
 * 記憶體內 HMAC 計算／常數時間驗證與安全隨機數適配器（Outbound Adapter）。
 */
public class InMemoryMacAndRandomProviderAdapter implements MacAndRandomProviderPort {

    /**
     * 記憶體引擎固定識別名稱。
     */
    public static final String PROVIDER_ID = "in-memory";

    private final InMemoryKeyStore keyStore;

    /**
     * 建立記憶體 MAC 與隨機數適配器。
     *
     * @param keyStore 記憶體金鑰儲存庫
     */
    public InMemoryMacAndRandomProviderAdapter(InMemoryKeyStore keyStore) {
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
    public MacSignProviderResult macSign(KeyRef keyRef, byte[] data) {
        return keyStore.macSign(keyRef, data);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public MacVerifyProviderResult macVerify(KeyRef keyRef, byte[] data, byte[] mac) {
        return keyStore.macVerify(keyRef, data, mac);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public RandomBytesProviderResult generateRandomBytes(int lengthBytes, String entropySource) {
        return keyStore.generateRandomBytes(lengthBytes, entropySource);
    }
}
