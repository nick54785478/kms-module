package com.kms.module.infrastructure.openbao.client.impl;

import com.kms.module.infrastructure.openbao.client.OpenBaoTransitMacClient;
import com.kms.module.infrastructure.openbao.mapper.OpenBaoKeyNameMapper;
import com.kms.module.infrastructure.openbao.translator.OpenBaoTransitExceptionTranslator;

import com.kms.module.application.shared.dto.provider.MacSignProviderResult;
import com.kms.module.application.shared.dto.provider.MacVerifyProviderResult;
import com.kms.module.application.shared.dto.provider.RandomBytesProviderResult;
import com.kms.module.application.shared.exception.KeyNotFoundException;
import com.kms.module.application.shared.exception.KmsEngineUnavailableException;
import com.kms.module.application.shared.exception.PurposeMismatchException;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.vault.core.VaultOperations;
import org.springframework.vault.support.VaultResponse;

/**
 * 基於 {@code spring-vault-core} 之 OpenBao Transit HMAC 與安全隨機數客戶端實作。
 *
 * <p>完整對接 OpenBao {@code /v1/{mount}/hmac/:name/:algorithm}、{@code /v1/{mount}/verify/:name/:algorithm}
 * 與 {@code /v1/{mount}/random/:source/:bytes}，並於隨機數解碼後立即清零暫存位元組陣列。
 */
public class SpringVaultOpenBaoTransitMacClient implements OpenBaoTransitMacClient {

    private static final String PROVIDER_ID = "openbao";
    private static final Pattern VAULT_HMAC_PATTERN = Pattern.compile("^vault:v([1-9][0-9]*):(.+)$");

    private final VaultOperations vaultOperations;
    private final String transitMount;
    private final OpenBaoKeyNameMapper keyNameMapper;
    private final OpenBaoTransitExceptionTranslator exceptionTranslator;

    /**
     * 建立 OpenBao Transit HMAC 與安全隨機數客戶端。
     *
     * @param vaultOperations     Spring Vault 核心操作物件
     * @param transitMount        Transit Secrets Engine 掛載路徑（預設 {@code transit}）
     * @param keyNameMapper       金鑰路徑映射器
     * @param exceptionTranslator 異常轉換器
     */
    public SpringVaultOpenBaoTransitMacClient(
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
    public MacSignProviderResult macSign(KeyRef keyRef, byte[] data) {
        try {
            String keyName = keyNameMapper.toOpenBaoKeyName(keyRef);
            Map<String, Object> keyMeta = requireHmacKeyMetadata(keyRef, keyName);
            KeyAlgorithm algorithm = resolveHmacAlgorithm(keyMeta, null);
            String hashSegment = toHashSegment(algorithm);

            Map<String, Object> body = new LinkedHashMap<>();
            body.put("input", Base64.getEncoder().encodeToString(data));
            if (keyRef.hasVersion()) {
                body.put("key_version", keyRef.version());
            }

            VaultResponse response = vaultOperations.write(
                    transitMount + "/hmac/" + keyName + "/" + hashSegment,
                    body
            );
            String vaultHmac = extractRequiredField(response, "hmac", "transit/hmac");
            Matcher matcher = VAULT_HMAC_PATTERN.matcher(vaultHmac);
            if (!matcher.matches()) {
                throw new KmsEngineUnavailableException("OpenBao returned malformed vault HMAC format", null);
            }
            int version = Integer.parseInt(matcher.group(1));
            byte[] macBytes = Base64.getDecoder().decode(matcher.group(2));
            return new MacSignProviderResult(macBytes, version, algorithm, PROVIDER_ID);
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/hmac", ex);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public MacVerifyProviderResult macVerify(KeyRef keyRef, byte[] data, byte[] mac) {
        try {
            String keyName = keyNameMapper.toOpenBaoKeyName(keyRef);
            Map<String, Object> keyMeta = requireHmacKeyMetadata(keyRef, keyName);
            KeyAlgorithm algorithm = resolveHmacAlgorithm(keyMeta, mac.length);
            String hashSegment = toHashSegment(algorithm);
            int version = keyRef.hasVersion() ? keyRef.version() : readInt(keyMeta, "latest_version", 1);

            String vaultHmac = "vault:v" + version + ":" + Base64.getEncoder().encodeToString(mac);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("input", Base64.getEncoder().encodeToString(data));
            body.put("hmac", vaultHmac);

            VaultResponse response = vaultOperations.write(
                    transitMount + "/verify/" + keyName + "/" + hashSegment,
                    body
            );
            boolean valid = response != null
                    && response.getData() != null
                    && Boolean.TRUE.equals(response.getData().get("valid"));
            return new MacVerifyProviderResult(valid, version, algorithm, PROVIDER_ID);
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/verify/hmac", ex);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public RandomBytesProviderResult generateRandomBytes(int lengthBytes, String entropySource) {
        try {
            String normalizedSource = normalizeEntropySource(entropySource);
            String path = transitMount + "/random/" + normalizedSource + "/" + lengthBytes;
            VaultResponse response = vaultOperations.write(path, Map.of("format", "base64"));
            String randomB64 = extractRequiredField(response, "random_bytes", "transit/random");
            byte[] decoded = Base64.getDecoder().decode(randomB64);
            try {
                return new RandomBytesProviderResult(SecretBytes.fromBytes(decoded), normalizedSource, PROVIDER_ID);
            } finally {
                Arrays.fill(decoded, (byte) 0);
            }
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/random", ex);
        }
    }

    private Map<String, Object> requireHmacKeyMetadata(KeyRef keyRef, String keyName) {
        VaultResponse response = vaultOperations.read(transitMount + "/keys/" + keyName);
        if (response == null || response.getData() == null) {
            throw new KeyNotFoundException("Key not found in OpenBao: " + keyRef.canonicalKeyPath());
        }
        Map<String, Object> data = response.getData();
        String type = data.get("type") != null ? data.get("type").toString().toLowerCase(Locale.ROOT) : "";
        if (!"hmac".equals(type)) {
            throw new PurposeMismatchException(
                    "Key '" + keyRef.canonicalKeyPath() + "' (" + type + ") is not an HMAC key"
            );
        }
        return data;
    }

    private KeyAlgorithm resolveHmacAlgorithm(Map<String, Object> keyMeta, Integer macByteLength) {
        if (macByteLength != null && macByteLength == 64) {
            return KeyAlgorithm.HMAC_SHA512;
        }
        int keySize = readInt(keyMeta, "key_size", 32);
        return (keySize >= 64) ? KeyAlgorithm.HMAC_SHA512 : KeyAlgorithm.HMAC_SHA256;
    }

    private String toHashSegment(KeyAlgorithm algorithm) {
        return (algorithm == KeyAlgorithm.HMAC_SHA512) ? "sha2-512" : "sha2-256";
    }

    private String normalizeEntropySource(String raw) {
        if (raw == null || raw.isBlank()) {
            return "platform";
        }
        return switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "seal", "all", "platform" -> raw.trim().toLowerCase(Locale.ROOT);
            default -> "platform";
        };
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

    private int readInt(Map<String, Object> data, String field, int defaultVal) {
        Object val = data.get(field);
        return val instanceof Number num ? num.intValue() : defaultVal;
    }
}
