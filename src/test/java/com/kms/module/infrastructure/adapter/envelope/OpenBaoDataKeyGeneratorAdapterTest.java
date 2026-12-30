package com.kms.module.infrastructure.adapter.envelope;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.kms.module.application.shared.dto.provider.DataKeyGeneratedProviderResult;
import com.kms.module.application.shared.exception.IntegrityCheckFailedException;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.openbao.client.impl.SpringVaultOpenBaoTransitDataKeyClient;
import com.kms.module.infrastructure.openbao.mapper.OpenBaoKeyNameMapper;
import com.kms.module.infrastructure.openbao.translator.OpenBaoTransitExceptionTranslator;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.vault.core.VaultOperations;
import org.springframework.vault.support.VaultResponse;

/**
 * {@link OpenBaoDataKeyGeneratorAdapter} 與 {@link SpringVaultOpenBaoTransitDataKeyClient} 單元測試。
 */
class OpenBaoDataKeyGeneratorAdapterTest {

    private VaultOperations vaultOperations;
    private OpenBaoDataKeyGeneratorAdapter adapter;

    @BeforeEach
    void setUp() {
        this.vaultOperations = mock(VaultOperations.class);
        SpringVaultOpenBaoTransitDataKeyClient client = new SpringVaultOpenBaoTransitDataKeyClient(
                vaultOperations,
                "transit",
                new OpenBaoKeyNameMapper(),
                new OpenBaoTransitExceptionTranslator()
        );
        this.adapter = new OpenBaoDataKeyGeneratorAdapter(client);
    }

    /**
     * Feature: OpenBao Transit DataKey 生成與解包對接
     * Scenario: 正確呼叫 transit/datakey/plaintext/:name 與 transit/decrypt/:name 並驗證版本號一致性
     *   Given 模擬 OpenBao 回傳 256-bit DEK 與 vault:v2 密文 DEK 的 VaultOperations
     *   When 呼叫 generateDataKey 與 decryptDataKey，並測試版本號不一致之偽造密文
     *   Then generateDataKey 正確傳遞 bits=256 並還原 32-byte DEK 與 keyVersion=2
     *   And decryptDataKey 正確解包 DEK；若外層版本號與內層 vault:vN 不符則拋出 IntegrityCheckFailedException
     */
    @Test
    void shouldGenerateAndDecryptDataKeyViaOpenBaoTransitEndpoints() {
        KeyRef keyRef = KeyRef.parse("keys/envelope-kek");
        byte[] rawDek = new byte[32];
        for (int i = 0; i < rawDek.length; i++) {
            rawDek[i] = (byte) (i + 1);
        }
        String dekB64 = Base64.getEncoder().encodeToString(rawDek);

        VaultResponse genResp = new VaultResponse();
        genResp.setData(Map.of(
                "plaintext", dekB64,
                "ciphertext", "vault:v2:wrappedDekPayload==",
                "key_version", 2
        ));
        when(vaultOperations.write(eq("transit/datakey/plaintext/keys__envelope-kek"), eq(Map.of("bits", 256))))
                .thenReturn(genResp);

        DataKeyGeneratedProviderResult generated = adapter.generateDataKey(keyRef);
        assertThat(generated.providerId()).isEqualTo("openbao");
        assertThat(generated.keyVersion()).isEqualTo(2);
        try (SecretBytes dek = generated.plaintextDek()) {
            assertThat(dek.copyOut()).isEqualTo(rawDek);
        }

        VaultResponse decResp = new VaultResponse();
        decResp.setData(Map.of("plaintext", dekB64));
        when(vaultOperations.write(eq("transit/decrypt/keys__envelope-kek"), anyMap())).thenReturn(decResp);

        try (SecretBytes unwrapped = adapter.decryptDataKey(keyRef, 2, generated.encryptedDek())) {
            assertThat(unwrapped.copyOut()).isEqualTo(rawDek);
        }
        verify(vaultOperations).write(
                eq("transit/decrypt/keys__envelope-kek"),
                eq(Map.of("ciphertext", "vault:v2:wrappedDekPayload=="))
        );

        assertThatThrownBy(() -> adapter.decryptDataKey(
                keyRef,
                1,
                "vault:v2:wrappedDekPayload==".getBytes(StandardCharsets.UTF_8)
        )).isInstanceOf(IntegrityCheckFailedException.class);
    }
}
