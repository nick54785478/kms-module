package com.kms.module.infrastructure.openbao.client.impl;

import com.kms.module.infrastructure.openbao.client.OpenBaoTransitDataKeyClient;
import com.kms.module.infrastructure.openbao.mapper.OpenBaoKeyNameMapper;
import com.kms.module.infrastructure.openbao.translator.OpenBaoTransitExceptionTranslator;

import com.kms.module.application.shared.dto.provider.DataKeyGeneratedProviderResult;
import com.kms.module.application.shared.exception.IntegrityCheckFailedException;
import com.kms.module.application.shared.exception.KmsEngineUnavailableException;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.vault.core.VaultOperations;
import org.springframework.vault.support.VaultResponse;

/**
 * 基於 {@code spring-vault-core} 之 OpenBao Transit DataKey 客戶端實作。
 *
 * <p>對接 OpenBao {@code POST /v1/{mount}/datakey/plaintext/:name}（{@code bits=256}）與
 * {@code POST /v1/{mount}/decrypt/:name}，並於所有解碼完成後立刻清零中間位元組陣列。
 */
public class SpringVaultOpenBaoTransitDataKeyClient implements OpenBaoTransitDataKeyClient {

    private static final String PROVIDER_ID = "openbao";
    private static final int DATA_KEY_BITS = 256;
    private static final Pattern VAULT_CIPHERTEXT_PATTERN = Pattern.compile("^vault:v([1-9][0-9]*):.+$");

    private final VaultOperations vaultOperations;
    private final String transitMount;
    private final OpenBaoKeyNameMapper keyNameMapper;
    private final OpenBaoTransitExceptionTranslator exceptionTranslator;

    /**
     * 建立 OpenBao Transit DataKey 客戶端。
     *
     * @param vaultOperations     Spring Vault 核心操作物件
     * @param transitMount        Transit Secrets Engine 掛載路徑（預設 {@code transit}）
     * @param keyNameMapper       金鑰路徑映射器
     * @param exceptionTranslator 異常轉換器
     */
    public SpringVaultOpenBaoTransitDataKeyClient(
            VaultOperations vaultOperations,
            String transitMount,
            OpenBaoKeyNameMapper keyNameMapper,
            OpenBaoTransitExceptionTranslator exceptionTranslator
    ) {
        this.vaultOperations = Objects.requireNonNull(vaultOperations, "vaultOperations must not be null");
        this.transitMount = (transitMount == null || transitMount.isBlank()) ? "transit" : transitMount.trim();
        this.keyNameMapper = Objects.requireNonNull(keyNameMapper, "keyNameMapper must not be null");
        this.exceptionTranslator = Objects.requireNonNull(exceptionTranslator, "exceptionTranslator must not be null");
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public DataKeyGeneratedProviderResult generateDataKey(KeyRef keyRef) {
        try {
            String keyName = keyNameMapper.toOpenBaoKeyName(keyRef);
            VaultResponse response = vaultOperations.write(
                    transitMount + "/datakey/plaintext/" + keyName,
                    Map.of("bits", DATA_KEY_BITS)
            );
            String plaintextB64 = extractRequiredField(response, "plaintext", "transit/datakey/plaintext");
            String ciphertext = extractRequiredField(response, "ciphertext", "transit/datakey/plaintext");
            int keyVersion = extractKeyVersion(response, ciphertext);

            byte[] decodedDek = decodeBase64Strict(plaintextB64, "OpenBao returned invalid Base64 DEK");
            try {
                SecretBytes dekSecret = SecretBytes.fromBytes(decodedDek);
                return new DataKeyGeneratedProviderResult(
                        dekSecret,
                        ciphertext.getBytes(StandardCharsets.UTF_8),
                        keyVersion,
                        PROVIDER_ID
                );
            } finally {
                Arrays.fill(decodedDek, (byte) 0);
            }
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/datakey/plaintext", ex);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public SecretBytes decryptDataKey(KeyRef keyRef, int keyVersion, byte[] encryptedDek) {
        try {
            if (encryptedDek == null || encryptedDek.length == 0) {
                throw new IntegrityCheckFailedException("Encrypted DEK payload is empty");
            }
            String vaultCiphertext = new String(encryptedDek, StandardCharsets.UTF_8);
            int embeddedVersion = parseVaultVersion(vaultCiphertext);
            if (embeddedVersion != keyVersion) {
                throw new IntegrityCheckFailedException("Envelope keyVersion does not match encrypted DEK version");
            }

            String keyName = keyNameMapper.toOpenBaoKeyName(keyRef);
            VaultResponse response = vaultOperations.write(
                    transitMount + "/decrypt/" + keyName,
                    Map.of("ciphertext", vaultCiphertext)
            );
            String plaintextB64 = extractRequiredField(response, "plaintext", "transit/decrypt/datakey");
            byte[] decodedDek = decodeBase64Strict(plaintextB64, "OpenBao returned invalid Base64 decrypted DEK");
            try {
                return SecretBytes.fromBytes(decodedDek);
            } finally {
                Arrays.fill(decodedDek, (byte) 0);
            }
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/decrypt/datakey", ex);
        }
    }

    private int extractKeyVersion(VaultResponse response, String vaultCiphertext) {
        Object versionObj = response.getData().get("key_version");
        if (versionObj instanceof Number num && num.intValue() >= 1) {
            return num.intValue();
        }
        return parseVaultVersion(vaultCiphertext);
    }

    private int parseVaultVersion(String vaultCiphertext) {
        Matcher matcher = VAULT_CIPHERTEXT_PATTERN.matcher(vaultCiphertext);
        if (!matcher.matches()) {
            throw new IntegrityCheckFailedException("Malformed OpenBao encrypted DEK format");
        }
        try {
            return Integer.parseInt(matcher.group(1));
        } catch (NumberFormatException ex) {
            throw new IntegrityCheckFailedException("OpenBao encrypted DEK version exceeds integer range", ex);
        }
    }

    private byte[] decodeBase64Strict(String b64, String errorMessage) {
        try {
            return Base64.getDecoder().decode(b64);
        } catch (IllegalArgumentException ex) {
            throw new KmsEngineUnavailableException(errorMessage, ex);
        }
    }

    private String extractRequiredField(VaultResponse response, String fieldName, String operation) {
        if (response == null || response.getData() == null || response.getData().get(fieldName) == null) {
            throw new KmsEngineUnavailableException(
                    "OpenBao did not return expected field '" + fieldName + "' for " + operation,
                    null
            );
        }
        return response.getData().get(fieldName).toString();
    }
}
