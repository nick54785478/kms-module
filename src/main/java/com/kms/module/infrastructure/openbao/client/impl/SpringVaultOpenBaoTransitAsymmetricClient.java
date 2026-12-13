package com.kms.module.infrastructure.openbao.client.impl;

import com.kms.module.infrastructure.openbao.client.OpenBaoTransitAsymmetricClient;
import com.kms.module.infrastructure.openbao.mapper.OpenBaoKeyNameMapper;
import com.kms.module.infrastructure.openbao.translator.OpenBaoTransitExceptionTranslator;

import com.kms.module.application.shared.dto.provider.AsymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricPublicKeyProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricSignProviderResult;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.exception.KeyNotFoundException;
import com.kms.module.application.shared.exception.KeyVersionUnusableException;
import com.kms.module.application.shared.exception.KmsEngineUnavailableException;
import com.kms.module.application.shared.exception.PurposeMismatchException;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.crypto.PublicKeyFormatNormalizer;
import com.kms.module.infrastructure.crypto.PublicKeyFormatNormalizer.NormalizedPublicKey;
import java.nio.charset.StandardCharsets;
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
 * 基於 {@code spring-vault-core} 之 OpenBao Transit 非對稱簽章、公鑰正規化與私鑰解密客戶端實作。
 *
 * <p>完整對接 OpenBao {@code /v1/{mount}/sign/:name}、{@code /v1/{mount}/verify/:name}、
 * {@code /v1/{mount}/decrypt/:name} 與 {@code GET /v1/{mount}/keys/:name}，並透過
 * {@link PublicKeyFormatNormalizer} 將原始 32-byte Ed25519 公鑰自動轉為標準 X.509 PEM/DER。
 */
public class SpringVaultOpenBaoTransitAsymmetricClient implements OpenBaoTransitAsymmetricClient {

    private static final String PROVIDER_ID = "openbao";
    private static final Pattern VAULT_SIGNATURE_PATTERN = Pattern.compile("^vault:v([1-9][0-9]*):(.+)$");

    private final VaultOperations vaultOperations;
    private final String transitMount;
    private final OpenBaoKeyNameMapper keyNameMapper;
    private final OpenBaoTransitExceptionTranslator exceptionTranslator;

    /**
     * 建立 OpenBao Transit 非對稱加解密與簽章客戶端。
     *
     * @param vaultOperations     Spring Vault 核心操作物件
     * @param transitMount        Transit Secrets Engine 掛載路徑（預設 {@code transit}）
     * @param keyNameMapper       金鑰路徑與演算法映射器
     * @param exceptionTranslator 異常轉換器
     */
    public SpringVaultOpenBaoTransitAsymmetricClient(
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
    public AsymmetricSignProviderResult sign(KeyRef keyRef, byte[] data, boolean prehashed) {
        try {
            String keyName = keyNameMapper.toOpenBaoKeyName(keyRef);
            Map<String, Object> keyMeta = requireKeyMetadata(keyRef, keyName);
            KeyAlgorithm algorithm = resolveAsymmetricSignAlgorithm(keyRef, keyMeta);
            if (prehashed && algorithm == KeyAlgorithm.ED25519) {
                throw new InvalidKmsArgumentException("ED25519 does not support prehashed signing");
            }

            Map<String, Object> body = new LinkedHashMap<>();
            body.put("input", Base64.getEncoder().encodeToString(data));
            if (keyRef.hasVersion()) {
                body.put("key_version", keyRef.version());
            }
            if (prehashed) {
                body.put("prehashed", true);
            }
            String signPath = transitMount + "/sign/" + keyName;
            if (algorithm == KeyAlgorithm.EC_P256_SHA256) {
                signPath = signPath + "/sha2-256";
                body.put("marshaling_algorithm", "asn1");
            } else if (algorithm == KeyAlgorithm.RSA_PSS_2048_SHA256) {
                signPath = signPath + "/sha2-256";
                body.put("signature_algorithm", "pss");
                body.put("salt_length", "hash");
            }

            VaultResponse response = vaultOperations.write(signPath, body);
            String vaultSig = extractRequiredField(response, "signature", "transit/sign");
            Matcher matcher = VAULT_SIGNATURE_PATTERN.matcher(vaultSig);
            if (!matcher.matches()) {
                throw new KmsEngineUnavailableException("OpenBao returned malformed vault signature format", null);
            }
            int version = Integer.parseInt(matcher.group(1));
            byte[] signatureBytes = Base64.getDecoder().decode(matcher.group(2));
            return new AsymmetricSignProviderResult(signatureBytes, version, algorithm, PROVIDER_ID);
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/sign", ex);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public AsymmetricPublicKeyProviderResult getPublicKey(KeyRef keyRef) {
        try {
            String keyName = keyNameMapper.toOpenBaoKeyName(keyRef);
            Map<String, Object> data = requireKeyMetadata(keyRef, keyName);

            String openBaoType = data.get("type") != null ? data.get("type").toString() : "";
            KeyAlgorithm algorithm = keyNameMapper.fromOpenBaoKeyType(openBaoType);
            if (!algorithm.isAsymmetric()) {
                throw new PurposeMismatchException("Key '" + keyRef.canonicalKeyPath() + "' is not an asymmetric key");
            }

            int latestVersion = readInt(data, "latest_version", 1);
            int minDecryptionVersion = readInt(data, "min_decryption_version", 1);
            int minAvailableVersion = readInt(data, "min_available_version", 1);
            int targetVersion = keyRef.hasVersion() ? keyRef.version() : latestVersion;

            if (targetVersion < minDecryptionVersion || targetVersion < minAvailableVersion) {
                throw new KeyVersionUnusableException(
                        "Key version " + targetVersion + " is below minimum usable version for " + keyRef.canonicalKeyPath()
                );
            }

            String rawPublicKey = extractVersionPublicKey(data, targetVersion, keyRef);
            NormalizedPublicKey normalized = PublicKeyFormatNormalizer.normalize(rawPublicKey, algorithm);
            KeyPurpose purpose = algorithm.supportedPurpose();
            return new AsymmetricPublicKeyProviderResult(
                    targetVersion,
                    algorithm,
                    purpose,
                    normalized.pem(),
                    normalized.der(),
                    PROVIDER_ID
            );
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/keys/publicKey", ex);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public AsymmetricDecryptProviderResult asymmetricDecrypt(KeyRef keyRef, byte[] ciphertext) {
        try {
            String keyName = keyNameMapper.toOpenBaoKeyName(keyRef);
            Map<String, Object> keyMeta = requireKeyMetadata(keyRef, keyName);
            String openBaoType = keyMeta.get("type") != null ? keyMeta.get("type").toString().toLowerCase(Locale.ROOT) : "";
            if (!openBaoType.startsWith("rsa-")) {
                throw new PurposeMismatchException(
                        "Key '" + keyRef.canonicalKeyPath() + "' (" + openBaoType + ") does not support ASYMMETRIC_DECRYPT"
                );
            }
            int latestVersion = readInt(keyMeta, "latest_version", 1);
            int targetVersion = keyRef.hasVersion() ? keyRef.version() : latestVersion;

            String vaultCiphertext;
            String asUtf8 = new String(ciphertext, StandardCharsets.UTF_8);
            if (VAULT_SIGNATURE_PATTERN.matcher(asUtf8).matches()) {
                vaultCiphertext = asUtf8;
            } else {
                vaultCiphertext = "vault:v" + targetVersion + ":" + Base64.getEncoder().encodeToString(ciphertext);
            }

            VaultResponse response = vaultOperations.write(
                    transitMount + "/decrypt/" + keyName,
                    Map.of("ciphertext", vaultCiphertext)
            );
            String plaintextB64 = extractRequiredField(response, "plaintext", "transit/decrypt/asymmetric");
            byte[] decoded = Base64.getDecoder().decode(plaintextB64);
            try {
                return new AsymmetricDecryptProviderResult(
                        SecretBytes.fromBytes(decoded),
                        targetVersion,
                        KeyAlgorithm.RSA_OAEP_2048_SHA256,
                        PROVIDER_ID
                );
            } finally {
                Arrays.fill(decoded, (byte) 0);
            }
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/decrypt/asymmetric", ex);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public boolean verifyRemote(KeyRef keyRef, byte[] data, byte[] signature, boolean prehashed) {
        try {
            String keyName = keyNameMapper.toOpenBaoKeyName(keyRef);
            Map<String, Object> keyMeta = requireKeyMetadata(keyRef, keyName);
            KeyAlgorithm algorithm = resolveAsymmetricSignAlgorithm(keyRef, keyMeta);
            int version = keyRef.hasVersion() ? keyRef.version() : readInt(keyMeta, "latest_version", 1);

            Map<String, Object> body = new LinkedHashMap<>();
            body.put("input", Base64.getEncoder().encodeToString(data));
            body.put("signature", "vault:v" + version + ":" + Base64.getEncoder().encodeToString(signature));
            if (prehashed) {
                body.put("prehashed", true);
            }
            String verifyPath = transitMount + "/verify/" + keyName;
            if (algorithm == KeyAlgorithm.EC_P256_SHA256) {
                verifyPath = verifyPath + "/sha2-256";
                body.put("marshaling_algorithm", "asn1");
            } else if (algorithm == KeyAlgorithm.RSA_PSS_2048_SHA256) {
                verifyPath = verifyPath + "/sha2-256";
                body.put("signature_algorithm", "pss");
                body.put("salt_length", "hash");
            }

            VaultResponse response = vaultOperations.write(verifyPath, body);
            if (response == null || response.getData() == null) {
                return false;
            }
            Object validObj = response.getData().get("valid");
            return validObj instanceof Boolean bool && bool;
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/verify", ex);
        }
    }

    private Map<String, Object> requireKeyMetadata(KeyRef keyRef, String keyName) {
        VaultResponse response = vaultOperations.read(transitMount + "/keys/" + keyName);
        if (response == null || response.getData() == null) {
            throw new KeyNotFoundException("Key not found in OpenBao: " + keyRef.canonicalKeyPath());
        }
        return response.getData();
    }

    private KeyAlgorithm resolveAsymmetricSignAlgorithm(KeyRef keyRef, Map<String, Object> keyMeta) {
        String openBaoType = keyMeta.get("type") != null ? keyMeta.get("type").toString() : "";
        KeyAlgorithm algorithm = keyNameMapper.fromOpenBaoKeyType(openBaoType);
        if (algorithm.supportedPurpose() != KeyPurpose.ASYMMETRIC_SIGN) {
            throw new PurposeMismatchException(
                    "Key '" + keyRef.canonicalKeyPath() + "' does not support ASYMMETRIC_SIGN"
            );
        }
        return algorithm;
    }

    private String extractVersionPublicKey(Map<String, Object> data, int targetVersion, KeyRef keyRef) {
        Object keysObj = data.get("keys");
        if (keysObj instanceof Map<?, ?> versionsMap) {
            Object verObj = versionsMap.get(String.valueOf(targetVersion));
            if (verObj instanceof Map<?, ?> verDetails && verDetails.get("public_key") != null) {
                return verDetails.get("public_key").toString();
            }
        }
        throw new KeyVersionUnusableException(
                "Public key not found for version " + targetVersion + " of key " + keyRef.canonicalKeyPath()
        );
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
