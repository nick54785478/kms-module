package com.kms.module.infrastructure.adapter.key;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.kms.module.application.shared.dto.provider.KeyProviderListGottenResult;
import com.kms.module.application.shared.dto.provider.KeyProviderMaterialResult;
import com.kms.module.application.shared.exception.BarrierSealedException;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.exception.KeyAlreadyExistsException;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.openbao.client.impl.SpringVaultOpenBaoTransitKeyClient;
import com.kms.module.infrastructure.openbao.mapper.OpenBaoKeyNameMapper;
import com.kms.module.infrastructure.openbao.translator.OpenBaoTransitExceptionTranslator;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.vault.VaultException;
import org.springframework.vault.core.VaultOperations;
import org.springframework.vault.support.VaultResponse;

/**
 * {@link OpenBaoKeyLifecycleProviderAdapter}、{@link OpenBaoKeyNameMapper} 與
 * {@link SpringVaultOpenBaoTransitKeyClient} 單元測試。
 */
class OpenBaoKeyLifecycleProviderAdapterTest {

    private VaultOperations vaultOperations;
    private OpenBaoKeyNameMapper mapper;
    private SpringVaultOpenBaoTransitKeyClient transitClient;
    private OpenBaoKeyLifecycleProviderAdapter adapter;

    @BeforeEach
    void setUp() {
        this.vaultOperations = mock(VaultOperations.class);
        this.mapper = new OpenBaoKeyNameMapper();
        this.transitClient = new SpringVaultOpenBaoTransitKeyClient(
                vaultOperations,
                "transit",
                mapper,
                new OpenBaoTransitExceptionTranslator()
        );
        this.adapter = new OpenBaoKeyLifecycleProviderAdapter(transitClient);
    }

    /**
     * Feature: OpenBao Transit 金鑰名稱雙向映射 (OpenBaoKeyNameMapper)
     * Scenario: 將 Google KMS 完整路徑編碼為 OpenBao 安全名稱並無損還原
     *   Given 一個包含多層斜線的 GCP 風格 KeyRef
     *   When 執行 toOpenBaoKeyName 與 fromOpenBaoKeyName
     *   Then 編碼結果不含斜線且還原後與原始 canonicalKeyPath 完全一致
     */
    @Test
    void shouldRoundTripOpenBaoKeyNamesLosslessly() {
        KeyRef gcpRef = KeyRef.parse("projects/p1/locations/global/keyRings/r1/cryptoKeys/k1/cryptoKeyVersions/2");
        String encoded = mapper.toOpenBaoKeyName(gcpRef);
        assertThat(encoded).isEqualTo("projects__p1__locations__global__keyRings__r1__cryptoKeys__k1");
        assertThat(mapper.fromOpenBaoKeyName(encoded)).isEqualTo(gcpRef.canonicalKeyPath());
    }

    /**
     * Feature: OpenBao Transit 建立、列表、輪換、組態更新、裁剪與刪除
     * Scenario: 透過 mocked VaultOperations 驗證全部 Transit 路徑呼叫與回應解析
     *   Given 一個模擬 OpenBao Transit API 的 VaultOperations
     *   When 透過 OpenBaoKeyLifecycleProviderAdapter 依序呼叫 createKey、listKeys、rotateKey、updateKeyConfig、trimOlderVersions 與 purgeKey
     *   Then 每個操作皆應呼叫正確的 OpenBao Transit REST 路徑並正確解析中繼資料
     */
    @Test
    void shouldCallExpectedOpenBaoTransitEndpointsForLifecycleOperations() {
        KeyRef keyRef = KeyRef.parse("keys/payment-kek");
        KeySpec spec = new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE);

        VaultResponse keyReadResponse = new VaultResponse();
        keyReadResponse.setData(Map.of(
                "type", "aes256-gcm96",
                "latest_version", 1,
                "min_decryption_version", 1,
                "min_encryption_version", 0,
                "min_available_version", 1,
                "deletion_allowed", true,
                "exportable", false,
                "imported_key", false,
                "keys", Map.of("1", 1_700_000_000L)
        ));

        when(vaultOperations.read("transit/keys/keys__payment-kek"))
                .thenReturn(null)
                .thenReturn(keyReadResponse);

        KeyProviderMaterialResult created = adapter.createKey(keyRef, spec, true);
        assertThat(created.keyRef()).isEqualTo("keys/payment-kek");
        assertThat(created.providerId()).isEqualTo("openbao");
        assertThat(created.latestVersion()).isEqualTo(1);
        assertThat(created.deletionAllowed()).isTrue();
        verify(vaultOperations).write(eq("transit/keys/keys__payment-kek"), anyMap());
        verify(vaultOperations).write(eq("transit/keys/keys__payment-kek/config"), eq(Map.of("deletion_allowed", true)));

        when(vaultOperations.list("transit/keys")).thenReturn(List.of("keys__payment-kek", "keys__audit-key"));
        KeyProviderListGottenResult listed = adapter.listKeys("keys/pay");
        assertThat(listed.keyRefs()).containsExactly("keys/payment-kek");

        when(vaultOperations.read("transit/keys/keys__payment-kek")).thenReturn(keyReadResponse);
        adapter.rotateKey(keyRef);
        verify(vaultOperations).write("transit/keys/keys__payment-kek/rotate", Map.of());

        adapter.updateKeyConfig(keyRef, 1, 1, true);
        verify(vaultOperations).write(
                eq("transit/keys/keys__payment-kek/config"),
                eq(Map.of("min_decryption_version", 1, "min_encryption_version", 1, "deletion_allowed", true))
        );

        adapter.trimOlderVersions(keyRef, 1);
        verify(vaultOperations).write("transit/keys/keys__payment-kek/trim", Map.of("min_available_version", 1));

        adapter.purgeKey(keyRef);
        verify(vaultOperations).delete("transit/keys/keys__payment-kek");
    }

    /**
     * Feature: OpenBao Transit BYOK 安全包裹協定 (RSA-OAEP-SHA256 + RFC 5649 AES-KWP)
     * Scenario: 使用真實 RSA-2048 測試金鑰對驗證本地包裹後之 ciphertext 可被模擬 OpenBao 端完整解包還原原始明文
     *   Given 一組模擬 OpenBao Transit /wrapping_key 回傳之真實 RSA-2048 公私鑰對與 32-byte 原始對稱金鑰
     *   When 呼叫 adapter.importKeyVersion 觸發本地包裹並寫入 transit/keys/{name}/import
     *   Then 寫入之 ciphertext 使用模擬 OpenBao 私鑰依序執行 RSA-OAEP-SHA256 解密與 AESWrapPad 解包後，
     *        應 100% 還原出原始 32-byte 金鑰材料
     */
    @Test
    @SuppressWarnings("unchecked")
    void shouldWrapByokMaterialUsingRsaOaepSha256AndAesKwpCorrectly() throws Exception {
        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(2048);
        KeyPair wrappingPair = rsaGen.generateKeyPair();
        String wrappingPem = "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(wrappingPair.getPublic().getEncoded())
                + "\n-----END PUBLIC KEY-----";

        VaultResponse wrappingResp = new VaultResponse();
        wrappingResp.setData(Map.of("public_key", wrappingPem));
        when(vaultOperations.read("transit/wrapping_key")).thenReturn(wrappingResp);

        VaultResponse importedReadResp = new VaultResponse();
        importedReadResp.setData(Map.of(
                "type", "aes256-gcm96",
                "latest_version", 1,
                "min_decryption_version", 1,
                "min_encryption_version", 0,
                "min_available_version", 1,
                "deletion_allowed", false,
                "exportable", false,
                "imported_key", true,
                "keys", Map.of("1", 1_700_000_000L)
        ));
        when(vaultOperations.read("transit/keys/keys__byok-aes"))
                .thenReturn(null)
                .thenReturn(importedReadResp);

        byte[] rawKey = new byte[32];
        for (int i = 0; i < rawKey.length; i++) {
            rawKey[i] = (byte) (i + 11);
        }

        KeyRef keyRef = KeyRef.parse("keys/byok-aes");
        KeySpec spec = new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE);
        try (SecretBytes secret = SecretBytes.fromBytes(rawKey)) {
            KeyProviderMaterialResult result = adapter.importKeyVersion(keyRef, spec, secret, true);
            assertThat(result.imported()).isTrue();
        }

        ArgumentCaptor<Map<String, Object>> bodyCaptor = ArgumentCaptor.forClass(Map.class);
        verify(vaultOperations).write(eq("transit/keys/keys__byok-aes/import"), bodyCaptor.capture());

        String ciphertextB64 = bodyCaptor.getValue().get("ciphertext").toString();
        byte[] combined = Base64.getDecoder().decode(ciphertextB64);
        int rsaBlockBytes = 2048 / 8;
        byte[] wrappedEphemeral = Arrays.copyOfRange(combined, 0, rsaBlockBytes);
        byte[] wrappedTarget = Arrays.copyOfRange(combined, rsaBlockBytes, combined.length);

        Cipher rsaUnwrap = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        rsaUnwrap.init(
                Cipher.DECRYPT_MODE,
                wrappingPair.getPrivate(),
                new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)
        );
        byte[] ephemeralAesKey = rsaUnwrap.doFinal(wrappedEphemeral);

        Cipher aesKwpUnwrap = Cipher.getInstance("AESWrapPad");
        aesKwpUnwrap.init(Cipher.UNWRAP_MODE, new SecretKeySpec(ephemeralAesKey, "AES"));
        byte[] recoveredRawKey = aesKwpUnwrap.unwrap(wrappedTarget, "AES", Cipher.SECRET_KEY).getEncoded();

        assertThat(recoveredRawKey).isEqualTo(rawKey);
    }

    /**
     * Feature: OpenBao Transit 異常精準轉換 (OpenBaoTransitExceptionTranslator)
     * Scenario: OpenBao 回報 Vault is sealed 或金鑰已存在時轉換為對應領域無關之標準 KMS 例外
     *   Given OpenBao 模擬回傳已存在金鑰與 Vault is sealed 錯誤
     *   When 呼叫 createKey 與 rotateKey
     *   Then 分別拋出 KeyAlreadyExistsException 與 BarrierSealedException
     */
    @Test
    void shouldTranslateOpenBaoTransitErrorsToStandardKmsExceptions() {
        KeyRef keyRef = KeyRef.parse("keys/existing-key");
        KeySpec spec = new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE);

        VaultResponse existing = new VaultResponse();
        existing.setData(Map.of("type", "aes256-gcm96"));
        when(vaultOperations.read("transit/keys/keys__existing-key")).thenReturn(existing);

        assertThatThrownBy(() -> adapter.createKey(keyRef, spec, false))
                .isInstanceOf(KeyAlreadyExistsException.class);

        when(vaultOperations.write("transit/keys/keys__existing-key/rotate", Map.of()))
                .thenThrow(new VaultException("Status 503 Service Unavailable: Vault is sealed"))
                .thenThrow(new VaultException("Status 400 Bad Request: imported key does not allow rotation"));

        assertThatThrownBy(() -> adapter.rotateKey(keyRef))
                .isInstanceOf(BarrierSealedException.class);

        assertThatThrownBy(() -> adapter.rotateKey(keyRef))
                .isInstanceOf(InvalidKmsArgumentException.class)
                .hasMessageContaining("Automatic rotation is disabled");
    }

    /**
     * Feature: OpenBao Ed25519 公鑰與未裁剪版本下限正規化
     * Scenario: OpenBao 回傳原始 32-byte Base64 Ed25519 公鑰與 min_available_version=0 時自動轉為標準 X.509 PEM 與 1
     *   Given OpenBao /transit/keys/{name} 回傳 Ed25519 32-byte 原始 Base64 公鑰、ISO-8601 creation_time 與 min_available_version=0
     *   When 呼叫 adapter.getKey 查詢金鑰詳細資訊
     *   Then 回傳之 minAvailableVersion 應正規化為 1，且 versions[0].publicKeyPem 應為標準 X.509 PEM 格式
     */
    @Test
    void shouldNormalizeOpenBaoRawEd25519PublicKeyAndZeroMinAvailableVersion() {
        byte[] rawEd25519Pub = new byte[32];
        for (int i = 0; i < rawEd25519Pub.length; i++) {
            rawEd25519Pub[i] = (byte) (i + 1);
        }
        String rawEd25519Base64 = Base64.getEncoder().encodeToString(rawEd25519Pub);

        VaultResponse ed25519Resp = new VaultResponse();
        ed25519Resp.setData(Map.of(
                "type", "ed25519",
                "latest_version", 1,
                "min_decryption_version", 1,
                "min_encryption_version", 0,
                "min_available_version", 0,
                "deletion_allowed", false,
                "exportable", false,
                "imported_key", false,
                "keys", Map.of("1", Map.of(
                        "public_key", rawEd25519Base64,
                        "creation_time", "2026-12-12T05:47:25.965Z"
                ))
        ));
        when(vaultOperations.read("transit/keys/keys__orders-invoice-sign")).thenReturn(ed25519Resp);

        KeyProviderMaterialResult detail = adapter.getKey(KeyRef.parse("keys/orders-invoice-sign")).orElseThrow();

        assertThat(detail.minAvailableVersion()).isEqualTo(1);
        assertThat(detail.versions()).hasSize(1);
        assertThat(detail.versions().get(0).publicKeyPem())
                .startsWith("-----BEGIN PUBLIC KEY-----\n")
                .endsWith("\n-----END PUBLIC KEY-----");
        assertThat(detail.versions().get(0).createdAtMs()).isPositive();
    }
}
