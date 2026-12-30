package com.kms.module.infrastructure.adapter.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.kms.module.application.shared.dto.provider.SymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricEncryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricRewrapProviderResult;
import com.kms.module.application.shared.exception.IntegrityCheckFailedException;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.openbao.client.impl.SpringVaultOpenBaoTransitCryptoClient;
import com.kms.module.infrastructure.openbao.mapper.OpenBaoKeyNameMapper;
import com.kms.module.infrastructure.openbao.translator.OpenBaoTransitExceptionTranslator;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.vault.VaultException;
import org.springframework.vault.core.VaultOperations;
import org.springframework.vault.support.VaultResponse;

/**
 * {@link OpenBaoSymmetricCryptoProviderAdapter} 與 {@link SpringVaultOpenBaoTransitCryptoClient} 單元測試。
 */
class OpenBaoSymmetricCryptoProviderAdapterTest {

    private VaultOperations vaultOperations;
    private OpenBaoSymmetricCryptoProviderAdapter adapter;

    @BeforeEach
    void setUp() {
        this.vaultOperations = mock(VaultOperations.class);
        SpringVaultOpenBaoTransitCryptoClient client = new SpringVaultOpenBaoTransitCryptoClient(
                vaultOperations,
                "transit",
                new OpenBaoKeyNameMapper(),
                new OpenBaoTransitExceptionTranslator()
        );
        this.adapter = new OpenBaoSymmetricCryptoProviderAdapter(client);
    }

    /**
     * Feature: OpenBao Transit 對稱加解密與 Rewrap 端點對接
     * Scenario: 驗證 encrypt、decrypt、rewrap 正確呼叫 Transit REST 路徑、傳遞 Base64 associated_data 並解析 vault:vN 版本號
     *   Given 一個模擬 OpenBao Transit 回應的 VaultOperations
     *   When 依序呼叫 adapter.encrypt、adapter.decrypt 與 adapter.rewrap
     *   Then 各方法分別請求 transit/encrypt、transit/decrypt 與 transit/rewrap 並附帶 associated_data
     *   And 正確解析出 vault:v1 與 vault:v2 版本號並還原明文 SecretBytes
     */
    @Test
    @SuppressWarnings("unchecked")
    void shouldCallOpenBaoTransitEncryptDecryptAndRewrapEndpointsProperly() {
        KeyRef keyRef = KeyRef.parse("keys/payment-kek");
        byte[] aad = "canonical-aad".getBytes(StandardCharsets.UTF_8);

        VaultResponse encryptResp = new VaultResponse();
        encryptResp.setData(Map.of("ciphertext", "vault:v1:encryptedPayload=="));
        when(vaultOperations.write(eq("transit/encrypt/keys__payment-kek"), anyMap())).thenReturn(encryptResp);

        SymmetricEncryptProviderResult encResult;
        try (SecretBytes pt = SecretBytes.fromUtf8("hello-openbao")) {
            encResult = adapter.encrypt(keyRef, pt, aad);
        }
        assertThat(encResult.keyVersion()).isEqualTo(1);
        assertThat(encResult.providerId()).isEqualTo("openbao");
        assertThat(new String(encResult.rawCiphertext(), StandardCharsets.UTF_8))
                .isEqualTo("vault:v1:encryptedPayload==");

        ArgumentCaptor<Map<String, Object>> encCaptor = ArgumentCaptor.forClass(Map.class);
        verify(vaultOperations).write(eq("transit/encrypt/keys__payment-kek"), encCaptor.capture());
        assertThat(encCaptor.getValue().get("associated_data"))
                .isEqualTo(Base64.getEncoder().encodeToString(aad));

        VaultResponse decryptResp = new VaultResponse();
        decryptResp.setData(Map.of(
                "plaintext", Base64.getEncoder().encodeToString("hello-openbao".getBytes(StandardCharsets.UTF_8))
        ));
        when(vaultOperations.write(eq("transit/decrypt/keys__payment-kek"), anyMap())).thenReturn(decryptResp);

        SymmetricDecryptProviderResult decResult = adapter.decrypt(keyRef, 1, encResult.rawCiphertext(), aad);
        try (SecretBytes recovered = decResult.plaintext()) {
            String text = recovered.expose(b -> new String(b, StandardCharsets.UTF_8));
            assertThat(text).isEqualTo("hello-openbao");
        }

        VaultResponse rewrapResp = new VaultResponse();
        rewrapResp.setData(Map.of("ciphertext", "vault:v2:rewrappedPayload=="));
        when(vaultOperations.write(eq("transit/rewrap/keys__payment-kek"), anyMap())).thenReturn(rewrapResp);

        SymmetricRewrapProviderResult rewrapResult = adapter.rewrap(keyRef, 1, encResult.rawCiphertext(), aad);
        assertThat(rewrapResult.newKeyVersion()).isEqualTo(2);
        assertThat(new String(rewrapResult.rawCiphertext(), StandardCharsets.UTF_8))
                .isEqualTo("vault:v2:rewrappedPayload==");
    }

    /**
     * Feature: OpenBao Transit 解密驗證失敗錯誤轉換
     * Scenario: OpenBao 回報 message authentication failed 時統一轉換為 IntegrityCheckFailedException
     *   Given OpenBao 模擬回傳 HTTP 400 message authentication failed
     *   When 呼叫 adapter.decrypt
     *   Then 拋出 IntegrityCheckFailedException（不洩漏 OpenBao 內部細節）
     */
    @Test
    void shouldTranslateAuthenticationFailureToIntegrityCheckFailedException() {
        KeyRef keyRef = KeyRef.parse("keys/payment-kek");
        when(vaultOperations.write(eq("transit/decrypt/keys__payment-kek"), anyMap()))
                .thenThrow(new VaultException("Status 400 Bad Request: cipher: message authentication failed"));

        assertThatThrownBy(() -> adapter.decrypt(
                keyRef,
                1,
                "vault:v1:tampered==".getBytes(StandardCharsets.UTF_8),
                new byte[0]
        )).isInstanceOf(IntegrityCheckFailedException.class);
    }
}
