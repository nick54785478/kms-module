package com.kms.module.infrastructure.adapter.asymmetric;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.kms.module.application.shared.dto.provider.AsymmetricPublicKeyProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricSignProviderResult;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.infrastructure.crypto.JcaLocalSignatureVerifier;
import com.kms.module.infrastructure.openbao.client.impl.SpringVaultOpenBaoTransitAsymmetricClient;
import com.kms.module.infrastructure.openbao.mapper.OpenBaoKeyNameMapper;
import com.kms.module.infrastructure.openbao.translator.OpenBaoTransitExceptionTranslator;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.vault.core.VaultOperations;
import org.springframework.vault.support.VaultResponse;

/**
 * {@link OpenBaoAsymmetricCryptoProviderAdapter} 與 OpenBao Ed25519 原始公鑰 X.509 正規化單元測試。
 */
class OpenBaoAsymmetricCryptoProviderAdapterTest {

    private VaultOperations vaultOperations;
    private OpenBaoAsymmetricCryptoProviderAdapter adapter;

    @BeforeEach
    void setUp() {
        this.vaultOperations = mock(VaultOperations.class);
        SpringVaultOpenBaoTransitAsymmetricClient client = new SpringVaultOpenBaoTransitAsymmetricClient(
                vaultOperations,
                "transit",
                new OpenBaoKeyNameMapper(),
                new OpenBaoTransitExceptionTranslator()
        );
        this.adapter = new OpenBaoAsymmetricCryptoProviderAdapter(client);
    }

    /**
     * Feature: OpenBao Ed25519 原始 32-byte 公鑰自動封裝為標準 X.509 PEM/DER 並本地驗章
     * Scenario: OpenBao 回傳未含 X.509 標頭之 32-byte Base64 Ed25519 公鑰時，自動正規化並能驗證真實 Ed25519 簽章
     *   Given 一組真實 Ed25519 金鑰對，抽取其 32-byte 原始公鑰模擬 OpenBao GET /transit/keys 回應
     *   When 呼叫 adapter.getPublicKey 取得正規化 PEM 與 DER，並對真實簽章進行本地 JCA 驗章
     *   Then 匯出之 PEM 應為標準 X.509 PEM、DER 長度必為 44 bytes，且本地 JCA 驗章回傳 true
     */
    @Test
    void shouldNormalizeRaw32ByteOpenBaoEd25519PublicKeyToStandardX509AndVerifySignature() throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] fullSpkiDer = pair.getPublic().getEncoded();
        byte[] raw32ByteEdPub = Arrays.copyOfRange(fullSpkiDer, fullSpkiDer.length - 32, fullSpkiDer.length);
        String openBaoRawPubB64 = Base64.getEncoder().encodeToString(raw32ByteEdPub);

        byte[] payload = "openbao-ed25519-msg".getBytes(StandardCharsets.UTF_8);
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(pair.getPrivate());
        signer.update(payload);
        byte[] realSig = signer.sign();

        VaultResponse keyRead = new VaultResponse();
        keyRead.setData(Map.of(
                "type", "ed25519",
                "latest_version", 1,
                "min_decryption_version", 1,
                "min_available_version", 1,
                "keys", Map.of("1", Map.of("public_key", openBaoRawPubB64))
        ));
        when(vaultOperations.read("transit/keys/keys__ed-jwt")).thenReturn(keyRead);

        VaultResponse signResp = new VaultResponse();
        signResp.setData(Map.of("signature", "vault:v1:" + Base64.getEncoder().encodeToString(realSig)));
        when(vaultOperations.write(eq("transit/sign/keys__ed-jwt"), anyMap())).thenReturn(signResp);

        KeyRef keyRef = KeyRef.parse("keys/ed-jwt");
        AsymmetricSignProviderResult signed = adapter.sign(keyRef, payload, false);
        assertThat(signed.algorithm()).isEqualTo(KeyAlgorithm.ED25519);
        assertThat(signed.keyVersion()).isEqualTo(1);
        assertThat(signed.signature()).isEqualTo(realSig);

        AsymmetricPublicKeyProviderResult pub = adapter.getPublicKey(keyRef);
        assertThat(pub.pem()).startsWith("-----BEGIN PUBLIC KEY-----");
        assertThat(pub.der()).hasSize(44);
        assertThat(pub.der()).isEqualTo(fullSpkiDer);

        boolean verified = new JcaLocalSignatureVerifier()
                .verify(pub.der(), KeyAlgorithm.ED25519, payload, signed.signature(), false);
        assertThat(verified).isTrue();
    }

    /**
     * Feature: OpenBao RSA-PSS 簽章參數對接 (pss + salt_length=hash)
     * Scenario: 對 rsa-2048 金鑰呼叫 sign 時固定帶入 signature_algorithm=pss 與 salt_length=hash 以確保與 JDK 互通
     *   Given 模擬 OpenBao rsa-2048 金鑰中繼資料與簽章回應
     *   When 呼叫 adapter.sign
     *   Then 請求路徑應為 transit/sign/{name}/sha2-256，且 Body 必含 signature_algorithm=pss 與 salt_length=hash
     */
    @Test
    @SuppressWarnings("unchecked")
    void shouldSendPssAndHashSaltLengthWhenSigningWithOpenBaoRsaKey() {
        VaultResponse keyRead = new VaultResponse();
        keyRead.setData(Map.of("type", "rsa-2048", "latest_version", 2));
        when(vaultOperations.read("transit/keys/keys__rsa-sign")).thenReturn(keyRead);

        VaultResponse signResp = new VaultResponse();
        signResp.setData(Map.of("signature", "vault:v2:" + Base64.getEncoder().encodeToString(new byte[]{1, 2, 3})));
        when(vaultOperations.write(eq("transit/sign/keys__rsa-sign/sha2-256"), anyMap())).thenReturn(signResp);

        AsymmetricSignProviderResult signed = adapter.sign(KeyRef.parse("keys/rsa-sign"), new byte[]{9, 8}, false);
        assertThat(signed.keyVersion()).isEqualTo(2);

        ArgumentCaptor<Map<String, Object>> captor = ArgumentCaptor.forClass(Map.class);
        verify(vaultOperations).write(eq("transit/sign/keys__rsa-sign/sha2-256"), captor.capture());
        assertThat(captor.getValue().get("signature_algorithm")).isEqualTo("pss");
        assertThat(captor.getValue().get("salt_length")).isEqualTo("hash");
    }
}
