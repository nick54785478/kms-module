package com.kms.module.infrastructure.adapter.mac;

import com.kms.module.application.port.out.mac.MacAndRandomProviderPort;
import com.kms.module.application.shared.dto.provider.MacSignProviderResult;
import com.kms.module.application.shared.dto.provider.MacVerifyProviderResult;
import com.kms.module.application.shared.dto.provider.RandomBytesProviderResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.infrastructure.openbao.client.OpenBaoTransitMacClient;
import java.util.Objects;

/**
 * OpenBao Transit HMAC 計算／驗證與安全隨機數適配器（Outbound Adapter，主力生產實作）。
 */
public class OpenBaoMacAndRandomProviderAdapter implements MacAndRandomProviderPort {

    /**
     * OpenBao 引擎固定識別名稱。
     */
    public static final String PROVIDER_ID = "openbao";

    private final OpenBaoTransitMacClient macClient;

    /**
     * 建立 OpenBao MAC 與隨機數適配器。
     *
     * @param macClient OpenBao Transit MAC 與隨機數客戶端
     */
    public OpenBaoMacAndRandomProviderAdapter(OpenBaoTransitMacClient macClient) {
        this.macClient = Objects.requireNonNull(macClient, "macClient must not be null");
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
        return macClient.macSign(keyRef, data);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public MacVerifyProviderResult macVerify(KeyRef keyRef, byte[] data, byte[] mac) {
        return macClient.macVerify(keyRef, data, mac);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public RandomBytesProviderResult generateRandomBytes(int lengthBytes, String entropySource) {
        return macClient.generateRandomBytes(lengthBytes, entropySource);
    }
}
