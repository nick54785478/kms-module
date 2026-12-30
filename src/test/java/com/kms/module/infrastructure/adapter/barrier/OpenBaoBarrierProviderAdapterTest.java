package com.kms.module.infrastructure.adapter.barrier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.kms.module.application.shared.dto.barrier.BarrierStatus;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderRekeyedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderStatusGottenResult;
import com.kms.module.application.shared.exception.BarrierAlreadyInitializedException;
import com.kms.module.application.shared.exception.BarrierSealedException;
import com.kms.module.application.shared.exception.InvalidUnsealCredentialException;
import com.kms.module.application.shared.exception.KmsEngineUnavailableException;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.openbao.client.impl.SpringVaultOpenBaoSysClient;
import com.kms.module.infrastructure.openbao.translator.OpenBaoSysExceptionTranslator;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.vault.VaultException;
import org.springframework.vault.core.VaultOperations;
import org.springframework.vault.core.VaultSysOperations;
import org.springframework.vault.support.VaultInitializationRequest;
import org.springframework.vault.support.VaultInitializationResponse;
import org.springframework.vault.support.VaultResponse;
import org.springframework.vault.support.VaultToken;
import org.springframework.vault.support.VaultUnsealStatus;

/**
 * {@link OpenBaoBarrierProviderAdapter} 與 {@link SpringVaultOpenBaoSysClient} 單元測試。
 */
class OpenBaoBarrierProviderAdapterTest {

    private VaultOperations vaultOperations;
    private VaultSysOperations sysOperations;
    private OpenBaoBarrierProviderAdapter adapter;

    @BeforeEach
    void setUp() {
        vaultOperations = mock(VaultOperations.class);
        sysOperations = mock(VaultSysOperations.class);
        when(vaultOperations.opsForSys()).thenReturn(sysOperations);

        SpringVaultOpenBaoSysClient sysClient = new SpringVaultOpenBaoSysClient(
                vaultOperations,
                new OpenBaoSysExceptionTranslator()
        );
        adapter = new OpenBaoBarrierProviderAdapter(sysClient);
    }

    /**
     * Feature: OpenBao 保險箱適配器初始化與解封
     * Scenario: 透過 spring-vault-core 呼叫 OpenBao /sys/init 並轉換為純 Java 載體
     *   Given OpenBao 回傳 3 份分片與 1 份初始 Root Token
     *   When 呼叫 OpenBaoBarrierProviderAdapter.initialize(3, 2)
     *   Then 回傳 providerId 為 "openbao"、狀態為 SEALED 且包含 3 份 SecretBytes 分片
     */
    @Test
    void shouldInitializeOpenBaoBarrierAndWrapSecrets() {
        VaultInitializationResponse initResp = mock(VaultInitializationResponse.class);
        when(initResp.getKeys()).thenReturn(List.of("share-1", "share-2", "share-3"));
        when(initResp.getRootToken()).thenReturn(VaultToken.of("s.root-token-123"));
        when(sysOperations.initialize(any(VaultInitializationRequest.class))).thenReturn(initResp);

        BarrierProviderInitializedResult payload = adapter.initialize(3, 2);

        assertThat(adapter.providerId()).isEqualTo("openbao");
        assertThat(payload.status()).isEqualTo(BarrierStatus.SEALED);
        assertThat(payload.unsealShares()).hasSize(3);
        assertThat(payload.initialRootToken().toString()).isEqualTo("[REDACTED]");
    }

    /**
     * Feature: OpenBao 保險箱適配器解封與狀態查詢
     * Scenario: 提交分片解封並正確映射 OpenBao VaultUnsealStatus
     *   Given OpenBao 已初始化且提交分片後解封完成
     *   When 呼叫 OpenBaoBarrierProviderAdapter.unseal
     *   Then 回傳狀態為 UNSEALED 且進度為 0
     */
    @Test
    void shouldUnsealOpenBaoBarrierAndMapStatus() {
        VaultUnsealStatus unsealStatus = mock(VaultUnsealStatus.class);
        when(unsealStatus.isSealed()).thenReturn(false);
        when(unsealStatus.getProgress()).thenReturn(0);
        when(unsealStatus.getSecretThreshold()).thenReturn(2);
        when(unsealStatus.getSecretShares()).thenReturn(3);
        when(sysOperations.isInitialized()).thenReturn(true);
        when(sysOperations.unseal("share-2")).thenReturn(unsealStatus);

        BarrierProviderStatusGottenResult status = adapter.unseal(SecretBytes.fromUtf8("share-2"));

        assertThat(status.status()).isEqualTo(BarrierStatus.UNSEALED);
        assertThat(status.threshold()).isEqualTo(2);
        assertThat(status.totalShares()).isEqualTo(3);
        verify(sysOperations).unseal("share-2");
    }

    /**
     * Feature: OpenBao 保險箱適配器 Rekey
     * Scenario: 於已解封狀態呼叫 OpenBao /sys/rekey/init 並取得新分片
     *   Given OpenBao 已初始化且為 UNSEALED，寫入 sys/rekey/init 回傳 2 份新分片
     *   When 呼叫 OpenBaoBarrierProviderAdapter.rekey(2, 2)
     *   Then 回傳包含 2 份新 SecretBytes 分片之 Rekey 載體
     */
    @Test
    void shouldRekeyOpenBaoBarrierWhenUnsealed() {
        VaultUnsealStatus unsealed = mock(VaultUnsealStatus.class);
        when(unsealed.isSealed()).thenReturn(false);
        when(sysOperations.isInitialized()).thenReturn(true);
        when(sysOperations.getUnsealStatus()).thenReturn(unsealed);

        VaultResponse rekeyResponse = new VaultResponse();
        rekeyResponse.setData(Map.of("keys", List.of("new-share-1", "new-share-2")));
        when(vaultOperations.write(eq("sys/rekey/init"), any())).thenReturn(rekeyResponse);

        BarrierProviderRekeyedResult result = adapter.rekey(2, 2);

        assertThat(result.status()).isEqualTo(BarrierStatus.UNSEALED);
        assertThat(result.newUnsealShares()).hasSize(2);
        assertThat(result.threshold()).isEqualTo(2);
        assertThat(result.totalShares()).isEqualTo(2);
    }

    /**
     * Feature: OpenBao 系統例外統一轉換
     * Scenario: 將底層 VaultException 精準翻譯為對應之脫敏 KmsException
     *   Given OpenBao 分別回傳已初始化、封存中、無效分片與 503 連線異常
     *   When 透過 OpenBaoBarrierProviderAdapter 執行對應操作
     *   Then 分別拋出 BarrierAlreadyInitializedException、BarrierSealedException、
     *        InvalidUnsealCredentialException 與可重試的 KmsEngineUnavailableException
     */
    @Test
    void shouldTranslateOpenBaoVaultExceptionsIntoStandardKmsExceptions() {
        when(sysOperations.initialize(any(VaultInitializationRequest.class)))
                .thenThrow(new VaultException("Vault is already initialized"));
        assertThatThrownBy(() -> adapter.initialize(3, 2))
                .isInstanceOf(BarrierAlreadyInitializedException.class);

        when(sysOperations.isInitialized()).thenReturn(true);
        when(sysOperations.unseal("bad-share"))
                .thenThrow(new VaultException("invalid key share"));
        assertThatThrownBy(() -> adapter.unseal(SecretBytes.fromUtf8("bad-share")))
                .isInstanceOf(InvalidUnsealCredentialException.class);

        VaultUnsealStatus sealedStatus = mock(VaultUnsealStatus.class);
        when(sealedStatus.isSealed()).thenReturn(true);
        when(sysOperations.getUnsealStatus()).thenReturn(sealedStatus);
        assertThatThrownBy(() -> adapter.rekey(3, 2))
                .isInstanceOf(BarrierSealedException.class);

        when(sysOperations.isInitialized()).thenThrow(new VaultException("Connection refused 503"));
        assertThatThrownBy(() -> adapter.getStatus())
                .isInstanceOf(KmsEngineUnavailableException.class)
                .satisfies(ex -> assertThat(((KmsEngineUnavailableException) ex).isRetryable()).isTrue());
    }
}
