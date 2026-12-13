package com.kms.module.infrastructure.openbao.client.impl;

import com.kms.module.infrastructure.openbao.client.OpenBaoTransitCryptoClient;
import com.kms.module.infrastructure.openbao.mapper.OpenBaoKeyNameMapper;
import com.kms.module.infrastructure.openbao.translator.OpenBaoTransitExceptionTranslator;

import com.kms.module.application.shared.dto.provider.SymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricEncryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricRewrapProviderResult;
import com.kms.module.application.shared.exception.IntegrityCheckFailedException;
import com.kms.module.application.shared.exception.KmsEngineUnavailableException;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.vault.core.VaultOperations;
import org.springframework.vault.support.VaultResponse;

/**
 * 基於 {@code spring-vault-core} 之 OpenBao Transit 對稱加解密與 Rewrap 客戶端實作。
 *
 * <p>完整對接 OpenBao {@code /v1/{mount}/encrypt/:name}、{@code /v1/{mount}/decrypt/:name} 與
 * {@code /v1/{mount}/rewrap/:name}，並於所有加解密過程中主動清零中間明文位元組緩衝區。
 */
public class SpringVaultOpenBaoTransitCryptoClient implements OpenBaoTransitCryptoClient {

    private static final String PROVIDER_ID = "openbao";
    private static final Pattern VAULT_CIPHERTEXT_PATTERN = Pattern.compile("^vault:v([1-9][0-9]*):.+$");

    private final VaultOperations vaultOperations;
    private final String transitMount;
    private final OpenBaoKeyNameMapper keyNameMapper;
    private final OpenBaoTransitExceptionTranslator exceptionTranslator;

    /**
     * 建立 OpenBao Transit 對稱加解密客戶端。
     *
     * @param vaultOperations     Spring Vault 核心操作物件
     * @param transitMount        Transit Secrets Engine 掛載路徑（預設 {@code transit}）
     * @param keyNameMapper       金鑰路徑與 OpenBao 名稱映射器
     * @param exceptionTranslator 異常轉換器
     */
    public SpringVaultOpenBaoTransitCryptoClient(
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
    public SymmetricEncryptProviderResult encrypt(KeyRef keyRef, SecretBytes plaintext, byte[] associatedData) {
        byte[] plaintextCopy = plaintext.copyOut();
        try {
            String keyName = keyNameMapper.toOpenBaoKeyName(keyRef);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("plaintext", Base64.getEncoder().encodeToString(plaintextCopy));
            if (associatedData != null && associatedData.length > 0) {
                body.put("associated_data", Base64.getEncoder().encodeToString(associatedData));
            }

            VaultResponse response = vaultOperations.write(transitMount + "/encrypt/" + keyName, body);
            String vaultCiphertext = extractRequiredField(response, "ciphertext", "transit/encrypt");
            int keyVersion = extractVaultCiphertextVersion(vaultCiphertext);
            return new SymmetricEncryptProviderResult(
                    vaultCiphertext.getBytes(StandardCharsets.UTF_8),
                    keyVersion,
                    PROVIDER_ID
            );
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/encrypt", ex);
        } finally {
            Arrays.fill(plaintextCopy, (byte) 0);
        }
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
        try {
            String vaultCiphertext = toValidatedVaultCiphertext(rawCiphertext);
            int embeddedVersion = extractVaultCiphertextVersion(vaultCiphertext);
            if (embeddedVersion != keyVersion) {
                throw new IntegrityCheckFailedException("Envelope keyVersion does not match inner ciphertext version");
            }

            String keyName = keyNameMapper.toOpenBaoKeyName(keyRef);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("ciphertext", vaultCiphertext);
            if (associatedData != null && associatedData.length > 0) {
                body.put("associated_data", Base64.getEncoder().encodeToString(associatedData));
            }

            VaultResponse response = vaultOperations.write(transitMount + "/decrypt/" + keyName, body);
            String plaintextB64 = extractRequiredField(response, "plaintext", "transit/decrypt");
            byte[] decoded;
            try {
                decoded = Base64.getDecoder().decode(plaintextB64);
            } catch (IllegalArgumentException ex) {
                throw new KmsEngineUnavailableException("OpenBao returned invalid Base64 plaintext", ex);
            }
            try {
                return new SymmetricDecryptProviderResult(SecretBytes.fromBytes(decoded), embeddedVersion, PROVIDER_ID);
            } finally {
                Arrays.fill(decoded, (byte) 0);
            }
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/decrypt", ex);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public SymmetricRewrapProviderResult rewrap(KeyRef keyRef, byte[] rawCiphertext, byte[] associatedData) {
        try {
            String vaultCiphertext = toValidatedVaultCiphertext(rawCiphertext);
            String keyName = keyNameMapper.toOpenBaoKeyName(keyRef);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("ciphertext", vaultCiphertext);
            if (associatedData != null && associatedData.length > 0) {
                body.put("associated_data", Base64.getEncoder().encodeToString(associatedData));
            }

            VaultResponse response = vaultOperations.write(transitMount + "/rewrap/" + keyName, body);
            String newVaultCiphertext = extractRequiredField(response, "ciphertext", "transit/rewrap");
            int newVersion = extractVaultCiphertextVersion(newVaultCiphertext);
            return new SymmetricRewrapProviderResult(
                    newVaultCiphertext.getBytes(StandardCharsets.UTF_8),
                    newVersion,
                    PROVIDER_ID
            );
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/rewrap", ex);
        }
    }

    private String toValidatedVaultCiphertext(byte[] rawCiphertext) {
        if (rawCiphertext == null || rawCiphertext.length == 0) {
            throw new IntegrityCheckFailedException("Inner ciphertext payload is empty");
        }
        String text = new String(rawCiphertext, StandardCharsets.UTF_8);
        if (!VAULT_CIPHERTEXT_PATTERN.matcher(text).matches()) {
            throw new IntegrityCheckFailedException("Inner OpenBao ciphertext format is malformed");
        }
        return text;
    }

    private int extractVaultCiphertextVersion(String vaultCiphertext) {
        Matcher matcher = VAULT_CIPHERTEXT_PATTERN.matcher(vaultCiphertext);
        if (!matcher.matches()) {
            throw new IntegrityCheckFailedException("Malformed OpenBao vault ciphertext header");
        }
        try {
            return Integer.parseInt(matcher.group(1));
        } catch (NumberFormatException ex) {
            throw new IntegrityCheckFailedException("OpenBao ciphertext version exceeds integer range", ex);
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
