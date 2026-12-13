package com.kms.module.infrastructure.openbao.client.impl;

import com.kms.module.infrastructure.openbao.client.OpenBaoSysClient;
import com.kms.module.infrastructure.openbao.translator.OpenBaoSysExceptionTranslator;

import com.kms.module.application.shared.dto.barrier.BarrierStatus;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderRekeyedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderStatusGottenResult;
import com.kms.module.application.shared.exception.BarrierNotInitializedException;
import com.kms.module.application.shared.exception.BarrierSealedException;
import com.kms.module.application.shared.exception.KmsEngineUnavailableException;
import com.kms.module.application.shared.security.SecretBytes;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.springframework.vault.core.VaultOperations;
import org.springframework.vault.core.VaultSysOperations;
import org.springframework.vault.support.VaultInitializationRequest;
import org.springframework.vault.support.VaultInitializationResponse;
import org.springframework.vault.support.VaultResponse;
import org.springframework.vault.support.VaultUnsealStatus;

/**
 * 基於 {@code spring-vault-core} 之 OpenBao Sys API 客戶端實作。
 *
 * <p>因為 OpenBao 之 {@code /v1/sys/*} API 與 Vault 高度相容，本類別直接透過
 * {@link VaultOperations} 與 {@link VaultSysOperations} 執行初始化、解封、封存、Rekey 與狀態查詢，
 * 並透由 {@link OpenBaoSysExceptionTranslator} 統一轉換錯誤。
 */
public class SpringVaultOpenBaoSysClient implements OpenBaoSysClient {

    private static final String SYS_REKEY_INIT_PATH = "sys/rekey/init";

    private final VaultOperations vaultOperations;
    private final OpenBaoSysExceptionTranslator exceptionTranslator;

    /**
     * 建立基於 Spring Vault 的 OpenBao Sys 客戶端。
     *
     * @param vaultOperations     Spring Vault 核心操作物件
     * @param exceptionTranslator 異常轉換器
     */
    public SpringVaultOpenBaoSysClient(
            VaultOperations vaultOperations,
            OpenBaoSysExceptionTranslator exceptionTranslator
    ) {
        this.vaultOperations = Objects.requireNonNull(vaultOperations, "vaultOperations must not be null");
        this.exceptionTranslator = Objects.requireNonNull(exceptionTranslator, "exceptionTranslator must not be null");
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public BarrierProviderInitializedResult initialize(int secretShares, int secretThreshold) {
        try {
            VaultSysOperations sysOps = vaultOperations.opsForSys();
            VaultInitializationRequest request = VaultInitializationRequest.create(secretShares, secretThreshold);
            VaultInitializationResponse response = sysOps.initialize(request);

            List<SecretBytes> shares = new ArrayList<>();
            for (String key : response.getKeys()) {
                shares.add(SecretBytes.fromUtf8(key));
            }
            SecretBytes rootToken = SecretBytes.fromUtf8(response.getRootToken().getToken());
            return new BarrierProviderInitializedResult(BarrierStatus.SEALED, shares, rootToken);
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("sys/init", ex);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public BarrierProviderStatusGottenResult unseal(SecretBytes keyShare) {
        try {
            VaultSysOperations sysOps = vaultOperations.opsForSys();
            if (!sysOps.isInitialized()) {
                throw new BarrierNotInitializedException("OpenBao barrier is not initialized");
            }
            String shareText = keyShare.expose(bytes -> new String(bytes, StandardCharsets.UTF_8));
            VaultUnsealStatus unsealStatus = sysOps.unseal(shareText);
            return mapUnsealStatus(unsealStatus);
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("sys/unseal", ex);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void seal() {
        try {
            VaultSysOperations sysOps = vaultOperations.opsForSys();
            if (!sysOps.isInitialized()) {
                throw new BarrierNotInitializedException("OpenBao barrier is not initialized");
            }
            sysOps.seal();
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("sys/seal", ex);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    @SuppressWarnings("unchecked")
    public BarrierProviderRekeyedResult rekey(int secretShares, int secretThreshold) {
        try {
            VaultSysOperations sysOps = vaultOperations.opsForSys();
            if (!sysOps.isInitialized()) {
                throw new BarrierNotInitializedException("OpenBao barrier is not initialized");
            }
            VaultUnsealStatus currentStatus = sysOps.getUnsealStatus();
            if (currentStatus.isSealed()) {
                throw new BarrierSealedException("OpenBao barrier must be unsealed before performing rekey");
            }

            Map<String, Object> body = Map.of(
                    "secret_shares", secretShares,
                    "secret_threshold", secretThreshold
            );
            VaultResponse response = vaultOperations.write(SYS_REKEY_INIT_PATH, body);
            List<SecretBytes> newShares = new ArrayList<>();
            if (response != null && response.getData() != null) {
                Object keysObj = response.getData().get("keys");
                if (keysObj instanceof List<?> rawKeys) {
                    for (Object item : rawKeys) {
                        if (item != null) {
                            newShares.add(SecretBytes.fromUtf8(item.toString()));
                        }
                    }
                }
            }
            return new BarrierProviderRekeyedResult(
                    BarrierStatus.UNSEALED,
                    newShares,
                    secretThreshold,
                    secretShares
            );
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("sys/rekey/init", ex);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public BarrierProviderStatusGottenResult getStatus() {
        try {
            VaultSysOperations sysOps = vaultOperations.opsForSys();
            if (!sysOps.isInitialized()) {
                return new BarrierProviderStatusGottenResult(BarrierStatus.UNINITIALIZED, 0, 0, 0);
            }
            VaultUnsealStatus unsealStatus = sysOps.getUnsealStatus();
            if (unsealStatus == null) {
                throw new KmsEngineUnavailableException("OpenBao returned null seal status", null);
            }
            return mapUnsealStatus(unsealStatus);
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("sys/seal-status", ex);
        }
    }

    private BarrierProviderStatusGottenResult mapUnsealStatus(VaultUnsealStatus unsealStatus) {
        BarrierStatus mappedStatus = unsealStatus.isSealed() ? BarrierStatus.SEALED : BarrierStatus.UNSEALED;
        int progress = unsealStatus.isSealed() ? unsealStatus.getProgress() : 0;
        return new BarrierProviderStatusGottenResult(
                mappedStatus,
                progress,
                unsealStatus.getSecretThreshold(),
                unsealStatus.getSecretShares()
        );
    }
}
