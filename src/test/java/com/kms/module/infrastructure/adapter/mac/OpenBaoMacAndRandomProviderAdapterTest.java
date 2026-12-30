package com.kms.module.infrastructure.adapter.mac;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.kms.module.application.shared.dto.provider.MacSignProviderResult;
import com.kms.module.application.shared.dto.provider.MacVerifyProviderResult;
import com.kms.module.application.shared.dto.provider.RandomBytesProviderResult;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.openbao.client.impl.SpringVaultOpenBaoTransitMacClient;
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
 * {@link OpenBaoMacAndRandomProviderAdapter} 與 {@link SpringVaultOpenBaoTransitMacClient} 單元測試。
 */
class OpenBaoMacAndRandomProviderAdapterTest {

    private VaultOperations vaultOperations;
    private OpenBaoMacAndRandomProviderAdapter adapter;

    @BeforeEach
    void setUp() {
        this.vaultOperations = mock(VaultOperations.class);
        SpringVaultOpenBaoTransitMacClient client = new SpringVaultOpenBaoTransitMacClient(
                vaultOperations,
                "transit",
                new OpenBaoKeyNameMapper(),
                new OpenBaoTransitExceptionTranslator()
        );
        this.adapter = new OpenBaoMacAndRandomProviderAdapter(client);
    }

    /**
     * Feature: OpenBao Transit HMAC 計算、驗證與安全隨機數端點對接
     * Scenario: 正確呼叫 transit/hmac/:name/sha2-256、transit/verify/:name/sha2-256 與 transit/random/platform/32
     *   Given 模擬 OpenBao Transit 回應之 VaultOperations
     *   When 依序執行 macSign、macVerify 與 generateRandomBytes(32)
     *   Then 正確剝除 vault:v1: 回傳原始 MAC、送出重建之 vault:v1: 驗章，並以 SecretBytes 封裝 32-byte 隨機數
     */
    @Test
    void shouldCallOpenBaoTransitHmacVerifyAndRandomEndpointsProperly() {
        KeyRef keyRef = KeyRef.parse("keys/webhook-hmac");
        byte[] fakeMac = new byte[32];
        fakeMac[0] = 0x5A;
        String fakeMacB64 = Base64.getEncoder().encodeToString(fakeMac);

        VaultResponse keyRead = new VaultResponse();
        keyRead.setData(Map.of("type", "hmac", "key_size", 32, "latest_version", 1));
        when(vaultOperations.read("transit/keys/keys__webhook-hmac")).thenReturn(keyRead);

        VaultResponse hmacResp = new VaultResponse();
        hmacResp.setData(Map.of("hmac", "vault:v1:" + fakeMacB64));
        when(vaultOperations.write(eq("transit/hmac/keys__webhook-hmac/sha2-256"), anyMap())).thenReturn(hmacResp);

        byte[] data = "payload".getBytes(StandardCharsets.UTF_8);
        MacSignProviderResult signed = adapter.macSign(keyRef, data);
        assertThat(signed.algorithm()).isEqualTo(KeyAlgorithm.HMAC_SHA256);
        assertThat(signed.keyVersion()).isEqualTo(1);
        assertThat(signed.mac()).isEqualTo(fakeMac);

        VaultResponse verifyResp = new VaultResponse();
        verifyResp.setData(Map.of("valid", true));
        when(vaultOperations.write(eq("transit/verify/keys__webhook-hmac/sha2-256"), anyMap())).thenReturn(verifyResp);

        MacVerifyProviderResult verified = adapter.macVerify(keyRef.withVersion(1), data, fakeMac);
        assertThat(verified.valid()).isTrue();

        byte[] randBytes = new byte[32];
        randBytes[31] = 0x7F;
        VaultResponse randResp = new VaultResponse();
        randResp.setData(Map.of("random_bytes", Base64.getEncoder().encodeToString(randBytes)));
        when(vaultOperations.write(eq("transit/random/platform/32"), eq(Map.of("format", "base64")))).thenReturn(randResp);

        RandomBytesProviderResult randomResult = adapter.generateRandomBytes(32, "platform");
        try (SecretBytes secret = randomResult.randomBytes()) {
            assertThat(secret.length()).isEqualTo(32);
            assertThat(secret.toString()).isEqualTo("[REDACTED]");
            assertThat(secret.copyOut()).isEqualTo(randBytes);
        }
        verify(vaultOperations).write(eq("transit/random/platform/32"), eq(Map.of("format", "base64")));
    }
}
