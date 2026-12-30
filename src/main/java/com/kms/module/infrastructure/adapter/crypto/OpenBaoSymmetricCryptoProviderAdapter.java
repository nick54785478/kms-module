package com.kms.module.infrastructure.adapter.crypto;

import com.kms.module.infrastructure.adapter.routing.ResilientCallExecutorAdapter;
import com.kms.module.application.port.out.crypto.SymmetricCryptoProviderPort;
import com.kms.module.application.port.out.routing.ResilientCallExecutorPort;
import com.kms.module.application.shared.dto.provider.SymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricEncryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricRewrapProviderResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.openbao.client.OpenBaoTransitCryptoClient;
import java.util.Objects;

/**
 * OpenBao Transit 對稱加解密與無明文重加密驅動適配器（Outbound Adapter，主力生產實作）。
 */
public class OpenBaoSymmetricCryptoProviderAdapter implements SymmetricCryptoProviderPort {

    /**
     * OpenBao 引擎固定識別名稱。
     */
    public static final String PROVIDER_ID = "openbao";

    private final OpenBaoTransitCryptoClient transitCryptoClient;
    private final ResilientCallExecutorPort resilientExecutor;

    /**
     * 建立 OpenBao 對稱加解密適配器（無重試直通模式）。
     *
     * @param transitCryptoClient OpenBao Transit 對稱加解密客戶端
     */
    public OpenBaoSymmetricCryptoProviderAdapter(OpenBaoTransitCryptoClient transitCryptoClient) {
        this(transitCryptoClient, ResilientCallExecutorAdapter.passThrough());
    }

    /**
     * 建立具容錯重試與逾時保護之 OpenBao 對稱加解密適配器。
     *
     * @param transitCryptoClient OpenBao Transit 對稱加解密客戶端
     * @param resilientExecutor   容錯執行器 Port（僅針對可重試之暫時性錯誤執行退避重試）
     */
    public OpenBaoSymmetricCryptoProviderAdapter(
            OpenBaoTransitCryptoClient transitCryptoClient,
            ResilientCallExecutorPort resilientExecutor
    ) {
        this.transitCryptoClient = Objects.requireNonNull(transitCryptoClient, "transitCryptoClient must not be null");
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
     * OpenBao 2.6.6 {@code /v1/transit/rewrap/:name} 目前僅支援無 AAD 密文之原生重加密。
     *
     * @return 固定回傳 {@code false}，使無 AAD 時走原生無明文 Rewrap，有 AAD 時由應用層安全降級重加密
     */
    @Override
    public boolean supportsNativeAadRewrap() {
        return false;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public SymmetricEncryptProviderResult encrypt(KeyRef keyRef, SecretBytes plaintext, byte[] associatedData) {
        return resilientExecutor.execute(
                "openbao.transit.encrypt",
                () -> transitCryptoClient.encrypt(keyRef, plaintext, associatedData)
        );
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public SymmetricDecryptProviderResult decrypt(
            KeyRef keyRef,
            int keyVersion,
            byte[] rawCiphertext,
            byte[] associatedData
    ) {
        return resilientExecutor.execute(
                "openbao.transit.decrypt",
                () -> transitCryptoClient.decrypt(keyRef, keyVersion, rawCiphertext, associatedData)
        );
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public SymmetricRewrapProviderResult rewrap(
            KeyRef keyRef,
            int sourceKeyVersion,
            byte[] rawCiphertext,
            byte[] associatedData
    ) {
        return resilientExecutor.execute(
                "openbao.transit.rewrap",
                () -> transitCryptoClient.rewrap(keyRef, rawCiphertext, associatedData)
        );
    }
}
