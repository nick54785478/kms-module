package com.kms.module.infrastructure.openbao.client.impl;

import com.kms.module.infrastructure.openbao.client.OpenBaoTransitKeyClient;
import com.kms.module.infrastructure.openbao.mapper.OpenBaoKeyNameMapper;
import com.kms.module.infrastructure.openbao.translator.OpenBaoTransitExceptionTranslator;

import com.kms.module.application.shared.dto.key.KeyVersionInfo;
import com.kms.module.application.shared.dto.provider.KeyProviderListGottenResult;
import com.kms.module.application.shared.dto.provider.KeyProviderMaterialResult;
import com.kms.module.application.shared.exception.KeyAlreadyExistsException;
import com.kms.module.application.shared.exception.KeyNotFoundException;
import com.kms.module.application.shared.exception.KmsEngineUnavailableException;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.crypto.PublicKeyFormatNormalizer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.vault.core.VaultOperations;
import org.springframework.vault.core.VaultSysOperations;
import org.springframework.vault.support.VaultMount;
import org.springframework.vault.support.VaultResponse;

/**
 * 基於 {@code spring-vault-core} 之 OpenBao Transit 金鑰生命週期客戶端實作。
 *
 * <p>完整對接 OpenBao {@code /v1/{mount}/keys/*} 端點（建立、查詢、列表、輪換、版本門檻組態、
 * 裁剪舊版、不可逆刪除，以及符合 RFC 5649 AES-KWP + RSA-OAEP-SHA256 之 BYOK 包裹匯入流程）。
 */
public class SpringVaultOpenBaoTransitKeyClient implements OpenBaoTransitKeyClient {

    private static final Logger LOGGER = LoggerFactory.getLogger(SpringVaultOpenBaoTransitKeyClient.class);
    private static final String PROVIDER_ID = "openbao";
    private static final int EPHEMERAL_AES_KEY_BYTES = 32;

    private final VaultOperations vaultOperations;
    private final String transitMount;
    private final OpenBaoKeyNameMapper keyNameMapper;
    private final OpenBaoTransitExceptionTranslator exceptionTranslator;
    private final boolean autoEnableTransit;
    private final SecureRandom secureRandom = new SecureRandom();
    private volatile boolean transitMountVerified;

    /**
     * 建立 OpenBao Transit 金鑰生命週期客戶端（預設不自動掛載 Transit Engine）。
     *
     * @param vaultOperations     Spring Vault 核心操作物件
     * @param transitMount        Transit Secrets Engine 掛載路徑（例如 {@code transit}）
     * @param keyNameMapper       金鑰路徑與演算法映射器
     * @param exceptionTranslator 異常轉換器
     */
    public SpringVaultOpenBaoTransitKeyClient(
            VaultOperations vaultOperations,
            String transitMount,
            OpenBaoKeyNameMapper keyNameMapper,
            OpenBaoTransitExceptionTranslator exceptionTranslator
    ) {
        this(vaultOperations, transitMount, keyNameMapper, exceptionTranslator, false);
    }

    /**
     * 建立 OpenBao Transit 金鑰生命週期客戶端。
     *
     * @param vaultOperations     Spring Vault 核心操作物件
     * @param transitMount        Transit Secrets Engine 掛載路徑（例如 {@code transit}）
     * @param keyNameMapper       金鑰路徑與演算法映射器
     * @param exceptionTranslator 異常轉換器
     * @param autoEnableTransit   首次呼叫時是否自動檢查並冪等啟用 Transit Secrets Engine
     */
    public SpringVaultOpenBaoTransitKeyClient(
            VaultOperations vaultOperations,
            String transitMount,
            OpenBaoKeyNameMapper keyNameMapper,
            OpenBaoTransitExceptionTranslator exceptionTranslator,
            boolean autoEnableTransit
    ) {
        this.vaultOperations = Objects.requireNonNull(vaultOperations, "vaultOperations must not be null");
        this.transitMount = (transitMount == null || transitMount.isBlank()) ? "transit" : transitMount.trim();
        this.keyNameMapper = Objects.requireNonNull(keyNameMapper, "keyNameMapper must not be null");
        this.exceptionTranslator = Objects.requireNonNull(exceptionTranslator, "exceptionTranslator must not be null");
        this.autoEnableTransit = autoEnableTransit;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyProviderMaterialResult createKey(KeyRef keyRef, KeySpec spec, boolean deletionAllowed) {
        try {
            ensureTransitMounted();
            String keyName = keyNameMapper.toOpenBaoKeyName(keyRef);
            if (readKeyRaw(keyName) != null) {
                throw new KeyAlreadyExistsException("Key already exists in OpenBao: " + keyRef.canonicalKeyPath());
            }

            Map<String, Object> createBody = new LinkedHashMap<>();
            String openBaoType = keyNameMapper.toOpenBaoKeyType(spec.algorithm());
            createBody.put("type", openBaoType);
            if ("hmac".equals(openBaoType)) {
                createBody.put("key_size", spec.algorithm().symmetricKeyBytes());
            }
            createBody.put("exportable", false);
            createBody.put("allow_plaintext_backup", false);
            vaultOperations.write(keyPath(keyName), createBody);

            if (deletionAllowed) {
                vaultOperations.write(keyPath(keyName) + "/config", Map.of("deletion_allowed", true));
            }
            return requireKeyMaterial(keyRef, keyName, spec);
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/keys/create", ex);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public Optional<KeyProviderMaterialResult> getKey(KeyRef keyRef) {
        try {
            ensureTransitMounted();
            String keyName = keyNameMapper.toOpenBaoKeyName(keyRef);
            VaultResponse response = readKeyRaw(keyName);
            if (response == null || response.getData() == null) {
                return Optional.empty();
            }
            return Optional.of(parseKeyMaterial(keyRef.canonicalKeyPath(), response.getData(), null));
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/keys/get", ex);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyProviderListGottenResult listKeys(String prefixFilter) {
        try {
            ensureTransitMounted();
            List<String> rawNames = vaultOperations.list(transitMount + "/keys");
            if (rawNames == null || rawNames.isEmpty()) {
                return new KeyProviderListGottenResult(List.of(), PROVIDER_ID);
            }
            List<String> mapped = rawNames.stream()
                    .map(keyNameMapper::fromOpenBaoKeyName)
                    .filter(k -> prefixFilter == null || prefixFilter.isBlank() || k.startsWith(prefixFilter))
                    .sorted(Comparator.naturalOrder())
                    .toList();
            return new KeyProviderListGottenResult(mapped, PROVIDER_ID);
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/keys/list", ex);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyProviderMaterialResult rotateKey(KeyRef keyRef) {
        try {
            String keyName = keyNameMapper.toOpenBaoKeyName(keyRef);
            vaultOperations.write(keyPath(keyName) + "/rotate", Map.of());
            return requireKeyMaterial(keyRef, keyName, null);
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/keys/rotate", ex);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyProviderMaterialResult updateKeyConfig(
            KeyRef keyRef,
            Integer minDecryptionVersion,
            Integer minEncryptionVersion,
            Boolean deletionAllowed
    ) {
        try {
            String keyName = keyNameMapper.toOpenBaoKeyName(keyRef);
            Map<String, Object> body = new LinkedHashMap<>();
            if (minDecryptionVersion != null) {
                body.put("min_decryption_version", minDecryptionVersion);
            }
            if (minEncryptionVersion != null) {
                body.put("min_encryption_version", minEncryptionVersion);
            }
            if (deletionAllowed != null) {
                body.put("deletion_allowed", deletionAllowed);
            }
            vaultOperations.write(keyPath(keyName) + "/config", body);
            return requireKeyMaterial(keyRef, keyName, null);
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/keys/config", ex);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyProviderMaterialResult trimOlderVersions(KeyRef keyRef, int minAvailableVersion) {
        try {
            String keyName = keyNameMapper.toOpenBaoKeyName(keyRef);
            vaultOperations.write(
                    keyPath(keyName) + "/trim",
                    Map.of("min_available_version", minAvailableVersion)
            );
            return requireKeyMaterial(keyRef, keyName, null);
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/keys/trim", ex);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void purgeKey(KeyRef keyRef) {
        try {
            String keyName = keyNameMapper.toOpenBaoKeyName(keyRef);
            vaultOperations.delete(keyPath(keyName));
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/keys/delete", ex);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyProviderMaterialResult importKeyVersion(
            KeyRef keyRef,
            KeySpec spec,
            SecretBytes rawMaterial,
            boolean allowRotation
    ) {
        try {
            ensureTransitMounted();
            String keyName = keyNameMapper.toOpenBaoKeyName(keyRef);
            VaultResponse wrappingResp = vaultOperations.read(transitMount + "/wrapping_key");
            if (wrappingResp == null || wrappingResp.getData() == null
                    || wrappingResp.getData().get("public_key") == null) {
                throw new KmsEngineUnavailableException("OpenBao did not return a transit wrapping public key", null);
            }
            String wrappingPem = wrappingResp.getData().get("public_key").toString();
            String wrappedCiphertextB64 = wrapKeyMaterialForOpenBao(wrappingPem, rawMaterial);

            Map<String, Object> importBody = new LinkedHashMap<>();
            importBody.put("ciphertext", wrappedCiphertextB64);
            importBody.put("hash_function", "SHA256");
            importBody.put("type", keyNameMapper.toOpenBaoKeyType(spec.algorithm()));
            importBody.put("allow_rotation", allowRotation);

            boolean keyAlreadyExists = readKeyRaw(keyName) != null;
            String importPath = keyAlreadyExists
                    ? keyPath(keyName) + "/import_version"
                    : keyPath(keyName) + "/import";
            vaultOperations.write(importPath, importBody);

            return requireKeyMaterial(keyRef, keyName, spec);
        } catch (RuntimeException ex) {
            throw exceptionTranslator.translate("transit/keys/import", ex);
        }
    }

    /**
     * 依據 OpenBao Transit BYOK 規範（RSA-OAEP-SHA256 + RFC 5649 AES-KWP）於本地安全包裹原始金鑰材料。
     *
     * @param wrappingPublicKeyPem OpenBao 回傳之 RSA-4096 PEM Wrapping Public Key
     * @param rawMaterial          欲匯入之原始金鑰材料
     * @return Base64 編碼之 {@code wrappedEphemeralKey || wrappedTargetKey}
     */
    String wrapKeyMaterialForOpenBao(String wrappingPublicKeyPem, SecretBytes rawMaterial) {
        byte[] ephemeralAesKey = new byte[EPHEMERAL_AES_KEY_BYTES];
        byte[] targetKeyBytes = rawMaterial.copyOut();
        try {
            secureRandom.nextBytes(ephemeralAesKey);
            PublicKey rsaWrappingKey = parseRsaPublicKeyPem(wrappingPublicKeyPem);

            Cipher aesKwp = Cipher.getInstance("AESWrapPad");
            aesKwp.init(Cipher.WRAP_MODE, new SecretKeySpec(ephemeralAesKey, "AES"));
            byte[] wrappedTargetKey = aesKwp.wrap(new SecretKeySpec(targetKeyBytes, "AES"));

            Cipher rsaOaep = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            OAEPParameterSpec oaepSpec = new OAEPParameterSpec(
                    "SHA-256",
                    "MGF1",
                    MGF1ParameterSpec.SHA256,
                    PSource.PSpecified.DEFAULT
            );
            rsaOaep.init(Cipher.ENCRYPT_MODE, rsaWrappingKey, oaepSpec);
            byte[] wrappedEphemeralKey = rsaOaep.doFinal(ephemeralAesKey);

            byte[] combined = new byte[wrappedEphemeralKey.length + wrappedTargetKey.length];
            System.arraycopy(wrappedEphemeralKey, 0, combined, 0, wrappedEphemeralKey.length);
            System.arraycopy(wrappedTargetKey, 0, combined, wrappedEphemeralKey.length, wrappedTargetKey.length);
            return Base64.getEncoder().encodeToString(combined);
        } catch (GeneralSecurityException ex) {
            throw new KmsEngineUnavailableException("Failed to wrap BYOK key material for OpenBao import", ex);
        } finally {
            Arrays.fill(ephemeralAesKey, (byte) 0);
            Arrays.fill(targetKeyBytes, (byte) 0);
        }
    }

    private PublicKey parseRsaPublicKeyPem(String pem) throws GeneralSecurityException {
        String sanitized = pem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s+", "");
        byte[] der = Base64.getDecoder().decode(sanitized.getBytes(StandardCharsets.UTF_8));
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
    }

    private VaultResponse readKeyRaw(String keyName) {
        return vaultOperations.read(keyPath(keyName));
    }

    private KeyProviderMaterialResult requireKeyMaterial(KeyRef keyRef, String keyName, KeySpec requestedSpec) {
        VaultResponse response = readKeyRaw(keyName);
        if (response == null || response.getData() == null) {
            throw new KeyNotFoundException("Key not found in OpenBao: " + keyRef.canonicalKeyPath());
        }
        return parseKeyMaterial(keyRef.canonicalKeyPath(), response.getData(), requestedSpec);
    }

    @SuppressWarnings("unchecked")
    private KeyProviderMaterialResult parseKeyMaterial(
            String canonicalKeyPath,
            Map<String, Object> data,
            KeySpec requestedSpec
    ) {
        String openBaoType = data.get("type") != null ? data.get("type").toString() : "aes256-gcm96";
        KeyAlgorithm algorithm = requestedSpec != null
                ? requestedSpec.algorithm()
                : keyNameMapper.fromOpenBaoKeyType(openBaoType);
        ProtectionLevel protectionLevel = requestedSpec != null
                ? requestedSpec.protectionLevel()
                : ProtectionLevel.SOFTWARE;

        int latestVersion = readInt(data, "latest_version", 1);
        int minDecryptionVersion = readInt(data, "min_decryption_version", 1);
        int minEncryptionVersion = readInt(data, "min_encryption_version", 0);
        // OpenBao 尚未裁剪過之金鑰會回傳 min_available_version=0，代表第 1 版起皆可用，統一正規化為至少 1
        int minAvailableVersion = Math.max(1, readInt(data, "min_available_version", 1));
        boolean deletionAllowed = readBoolean(data, "deletion_allowed", false);
        boolean exportable = readBoolean(data, "exportable", false);
        boolean imported = readBoolean(data, "imported_key", false);

        List<KeyVersionInfo> versions = new ArrayList<>();
        Object keysObj = data.get("keys");
        if (keysObj instanceof Map<?, ?> rawVersionMap) {
            for (Map.Entry<?, ?> entry : rawVersionMap.entrySet()) {
                int verNum = Integer.parseInt(entry.getKey().toString());
                String publicKeyPem = null;
                long createdAtMs = 0L;
                if (entry.getValue() instanceof Number epochSeconds) {
                    createdAtMs = epochSeconds.longValue() * 1000L;
                } else if (entry.getValue() instanceof Map<?, ?> verDetails) {
                    Object pubObj = verDetails.get("public_key");
                    if (pubObj != null && !pubObj.toString().isBlank()) {
                        publicKeyPem = PublicKeyFormatNormalizer.normalize(pubObj.toString(), algorithm).pem();
                    }
                    Object creationTimeObj = verDetails.get("creation_time");
                    if (creationTimeObj instanceof Number num) {
                        createdAtMs = num.longValue() * 1000L;
                    } else if (creationTimeObj instanceof String isoText && !isoText.isBlank()) {
                        createdAtMs = parseIsoTimestampMs(isoText);
                    }
                }
                boolean usable = verNum >= minAvailableVersion && verNum >= minDecryptionVersion;
                versions.add(new KeyVersionInfo(verNum, usable, publicKeyPem, createdAtMs));
            }
            versions.sort(Comparator.comparingInt(KeyVersionInfo::version));
        }

        return new KeyProviderMaterialResult(
                canonicalKeyPath,
                keyNameMapper.derivePurpose(algorithm),
                algorithm,
                protectionLevel,
                PROVIDER_ID,
                latestVersion,
                minDecryptionVersion,
                minEncryptionVersion,
                minAvailableVersion,
                deletionAllowed,
                exportable,
                imported,
                List.copyOf(versions)
        );
    }

    private void ensureTransitMounted() {
        if (!autoEnableTransit || transitMountVerified) {
            return;
        }
        synchronized (this) {
            if (transitMountVerified) {
                return;
            }
            try {
                VaultSysOperations sysOps = vaultOperations.opsForSys();
                Map<String, VaultMount> mounts = sysOps.getMounts();
                String mountKeyWithSlash = transitMount + "/";
                boolean alreadyMounted = mounts != null
                        && (mounts.containsKey(mountKeyWithSlash) || mounts.containsKey(transitMount));
                if (!alreadyMounted) {
                    LOGGER.info("OpenBao Transit Secrets Engine not found at '{}'; mounting automatically.", transitMount);
                    sysOps.mount(transitMount, VaultMount.create("transit"));
                }
                transitMountVerified = true;
            } catch (RuntimeException ex) {
                String msg = ex.getMessage() == null ? "" : ex.getMessage().toLowerCase(Locale.ROOT);
                if (msg.contains("permission denied")) {
                    LOGGER.debug("Token lacks sys/mounts permission; assuming '{}' is already mounted.", transitMount);
                    transitMountVerified = true;
                    return;
                }
                if (msg.contains("path is already in use")) {
                    transitMountVerified = true;
                    return;
                }
                throw ex;
            }
        }
    }

    private long parseIsoTimestampMs(String isoText) {
        try {
            return Instant.parse(isoText.trim()).toEpochMilli();
        } catch (DateTimeParseException ex) {
            return 0L;
        }
    }

    private String keyPath(String keyName) {
        return transitMount + "/keys/" + keyName;
    }

    private int readInt(Map<String, Object> data, String field, int defaultVal) {
        Object val = data.get(field);
        return val instanceof Number num ? num.intValue() : defaultVal;
    }

    private boolean readBoolean(Map<String, Object> data, String field, boolean defaultVal) {
        Object val = data.get(field);
        return val instanceof Boolean bool ? bool : defaultVal;
    }
}
