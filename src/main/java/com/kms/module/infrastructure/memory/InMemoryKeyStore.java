package com.kms.module.infrastructure.memory;

import com.kms.module.application.shared.dto.barrier.BarrierStatus;
import com.kms.module.application.shared.dto.key.KeyVersionInfo;
import com.kms.module.application.shared.dto.provider.KeyProviderListGottenResult;
import com.kms.module.application.shared.dto.provider.KeyProviderMaterialResult;
import com.kms.module.application.shared.exception.BarrierNotInitializedException;
import com.kms.module.application.shared.exception.BarrierSealedException;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.exception.KeyAlreadyExistsException;
import com.kms.module.application.shared.exception.KeyNotFoundException;
import com.kms.module.application.shared.exception.KeyVersionUnusableException;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.SecretBytes;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeMap;

/**
 * 記憶體內金鑰生命週期儲存庫（供本機零依賴開發與單元測試使用）。
 *
 * <p>與 {@link InMemoryBarrierStore} 緊密連動：當保險箱處於 {@code UNINITIALIZED} 或 {@code SEALED}
 * 狀態時拒絕所有金鑰操作；並使用 JDK 標準 JCA 產生真實的對稱／非對稱／HMAC 金鑰材料，
 * 同時在裁剪舊版與清除金鑰時主動清零（Zeroize）敏感記憶體。
 */
public class InMemoryKeyStore {

    private static final String PROVIDER_ID = "in-memory";

    private final InMemoryBarrierStore barrierStore;
    private final SecureRandom secureRandom = new SecureRandom();
    private final Map<String, StoredKey> keys = new TreeMap<>();

    /**
     * 建立記憶體內金鑰儲存庫。
     *
     * @param barrierStore 關聯之記憶體保險箱儲存庫
     */
    public InMemoryKeyStore(InMemoryBarrierStore barrierStore) {
        this.barrierStore = Objects.requireNonNull(barrierStore, "barrierStore must not be null");
    }

    /**
     * 建立邏輯金鑰與初始第 1 版真實金鑰材料。
     *
     * @param keyRef          邏輯金鑰路徑
     * @param spec            金鑰規格
     * @param deletionAllowed 是否允許日後刪除
     * @return 建立後之完整金鑰載體
     */
    public synchronized KeyProviderMaterialResult createKey(KeyRef keyRef, KeySpec spec, boolean deletionAllowed) {
        ensureBarrierUnsealed();
        String path = keyRef.canonicalKeyPath();
        if (keys.containsKey(path)) {
            throw new KeyAlreadyExistsException("Key already exists: " + path);
        }

        StoredVersion v1 = generateVersion(1, spec.algorithm());
        StoredKey storedKey = new StoredKey(path, spec, deletionAllowed, false, true);
        storedKey.versions.put(1, v1);
        keys.put(path, storedKey);
        return toMaterialResult(storedKey);
    }

    /**
     * 查詢單一邏輯金鑰中繼資料。
     *
     * @param keyRef 邏輯金鑰路徑
     * @return 若存在回傳金鑰載體
     */
    public synchronized Optional<KeyProviderMaterialResult> getKey(KeyRef keyRef) {
        ensureBarrierUnsealed();
        StoredKey storedKey = keys.get(keyRef.canonicalKeyPath());
        return Optional.ofNullable(storedKey).map(this::toMaterialResult);
    }

    /**
     * 列出符合選填前綴條件之金鑰路徑清單。
     *
     * @param prefixFilter 路徑前綴過濾條件（可為 {@code null}）
     * @return 金鑰路徑清單載體
     */
    public synchronized KeyProviderListGottenResult listKeys(String prefixFilter) {
        ensureBarrierUnsealed();
        List<String> matched = keys.keySet().stream()
                .filter(k -> prefixFilter == null || prefixFilter.isBlank() || k.startsWith(prefixFilter))
                .sorted(Comparator.naturalOrder())
                .toList();
        return new KeyProviderListGottenResult(matched, PROVIDER_ID);
    }

    /**
     * 輪換金鑰產生遞增之最新版本。
     *
     * @param keyRef 邏輯金鑰路徑
     * @return 輪換後之完整金鑰載體
     */
    public synchronized KeyProviderMaterialResult rotateKey(KeyRef keyRef) {
        ensureBarrierUnsealed();
        StoredKey storedKey = requireKey(keyRef);
        if (!storedKey.allowRotation) {
            throw new InvalidKmsArgumentException("Rotation is disabled for imported key: " + storedKey.keyRef);
        }
        int nextVersion = storedKey.latestVersion + 1;
        storedKey.versions.put(nextVersion, generateVersion(nextVersion, storedKey.spec.algorithm()));
        storedKey.latestVersion = nextVersion;
        return toMaterialResult(storedKey);
    }

    /**
     * 更新金鑰版本門檻與刪除保護組態。
     *
     * @param keyRef               邏輯金鑰路徑
     * @param minDecryptionVersion 最低允許解密版本
     * @param minEncryptionVersion 最低允許加密版本
     * @param deletionAllowed      是否允許刪除
     * @return 更新後之完整金鑰載體
     */
    public synchronized KeyProviderMaterialResult updateKeyConfig(
            KeyRef keyRef,
            Integer minDecryptionVersion,
            Integer minEncryptionVersion,
            Boolean deletionAllowed
    ) {
        ensureBarrierUnsealed();
        StoredKey storedKey = requireKey(keyRef);
        if (minDecryptionVersion != null) {
            if (minDecryptionVersion > storedKey.latestVersion) {
                throw new InvalidKmsArgumentException("minDecryptionVersion cannot exceed latestVersion");
            }
            if (minDecryptionVersion < storedKey.minAvailableVersion) {
                throw new InvalidKmsArgumentException("minDecryptionVersion cannot be lower than minAvailableVersion");
            }
            storedKey.minDecryptionVersion = minDecryptionVersion;
        }
        if (minEncryptionVersion != null) {
            if (minEncryptionVersion > storedKey.latestVersion) {
                throw new InvalidKmsArgumentException("minEncryptionVersion cannot exceed latestVersion");
            }
            storedKey.minEncryptionVersion = minEncryptionVersion;
        }
        if (deletionAllowed != null) {
            storedKey.deletionAllowed = deletionAllowed;
        }
        return toMaterialResult(storedKey);
    }

    /**
     * 裁剪並永久抹除低於指定門檻之舊版本材料。
     *
     * @param keyRef              邏輯金鑰路徑
     * @param minAvailableVersion 最低保留版本號
     * @return 裁剪後之完整金鑰載體
     */
    public synchronized KeyProviderMaterialResult trimOlderVersions(KeyRef keyRef, int minAvailableVersion) {
        ensureBarrierUnsealed();
        StoredKey storedKey = requireKey(keyRef);
        if (minAvailableVersion > storedKey.latestVersion) {
            throw new InvalidKmsArgumentException("minAvailableVersion cannot exceed latestVersion");
        }
        if (minAvailableVersion < storedKey.minAvailableVersion) {
            throw new InvalidKmsArgumentException("minAvailableVersion cannot decrease once trimmed");
        }

        for (StoredVersion version : storedKey.versions.values()) {
            if (version.version < minAvailableVersion) {
                version.zeroize();
            }
        }
        storedKey.minAvailableVersion = minAvailableVersion;
        if (storedKey.minDecryptionVersion < minAvailableVersion) {
            storedKey.minDecryptionVersion = minAvailableVersion;
        }
        return toMaterialResult(storedKey);
    }

    /**
     * 不可逆清除整把邏輯金鑰（須先開啟 {@code deletionAllowed = true}）。
     *
     * @param keyRef 邏輯金鑰路徑
     */
    public synchronized void purgeKey(KeyRef keyRef) {
        ensureBarrierUnsealed();
        StoredKey storedKey = requireKey(keyRef);
        if (!storedKey.deletionAllowed) {
            throw new KeyVersionUnusableException(
                    "Deletion is not allowed for key (enable deletionAllowed first): " + storedKey.keyRef
            );
        }
        for (StoredVersion version : storedKey.versions.values()) {
            version.zeroize();
        }
        keys.remove(storedKey.keyRef);
    }

    /**
     * 匯入外部自有金鑰材料（BYOK）；若金鑰尚不存在則建立第 1 版，若已存在且為 BYOK 金鑰則新增下一版本。
     *
     * @param keyRef        邏輯金鑰路徑
     * @param spec          金鑰規格
     * @param rawMaterial   外部原始金鑰材料
     * @param allowRotation 是否允許後續輪換
     * @return 匯入後之完整金鑰載體
     */
    public synchronized KeyProviderMaterialResult importKeyVersion(
            KeyRef keyRef,
            KeySpec spec,
            SecretBytes rawMaterial,
            boolean allowRotation
    ) {
        ensureBarrierUnsealed();
        String path = keyRef.canonicalKeyPath();
        StoredKey existing = keys.get(path);
        byte[] materialCopy = rawMaterial.copyOut();

        try {
            if (existing == null) {
                StoredVersion v1 = buildImportedVersion(1, spec.algorithm(), materialCopy);
                StoredKey created = new StoredKey(path, spec, false, true, allowRotation);
                created.versions.put(1, v1);
                keys.put(path, created);
                return toMaterialResult(created);
            }
            if (!existing.imported) {
                throw new KeyAlreadyExistsException("Cannot import version into non-BYOK key: " + path);
            }
            if (!existing.spec.equals(spec)) {
                throw new InvalidKmsArgumentException("Imported version spec does not match existing key spec");
            }
            int nextVersion = existing.latestVersion + 1;
            existing.versions.put(nextVersion, buildImportedVersion(nextVersion, spec.algorithm(), materialCopy));
            existing.latestVersion = nextVersion;
            return toMaterialResult(existing);
        } finally {
            Arrays.fill(materialCopy, (byte) 0);
        }
    }

    /**
     * 供同行程其他模組（如模組 03/04/05/06）檢查指定版本材料是否已被清零（主要用於測試與後續運算引擎）。
     *
     * @param keyRef  邏輯金鑰路徑
     * @param version 版本號
     * @return 若該版本仍存有可用材料回傳 {@code true}
     */
    public synchronized boolean hasActiveMaterial(KeyRef keyRef, int version) {
        StoredKey storedKey = keys.get(keyRef.canonicalKeyPath());
        if (storedKey == null) {
            return false;
        }
        StoredVersion storedVersion = storedKey.versions.get(version);
        return storedVersion != null && storedVersion.available && storedVersion.material != null;
    }

    private StoredKey requireKey(KeyRef keyRef) {
        StoredKey storedKey = keys.get(keyRef.canonicalKeyPath());
        if (storedKey == null) {
            throw new KeyNotFoundException("Key not found: " + keyRef.canonicalKeyPath());
        }
        return storedKey;
    }

    private void ensureBarrierUnsealed() {
        BarrierStatus status = barrierStore.getStatus().status();
        if (status == BarrierStatus.UNINITIALIZED) {
            throw new BarrierNotInitializedException("Barrier must be initialized before accessing keys");
        }
        if (status != BarrierStatus.UNSEALED) {
            throw new BarrierSealedException("Barrier is sealed; unseal before accessing keys");
        }
    }

    private StoredVersion generateVersion(int versionNum, KeyAlgorithm algorithm) {
        long nowMs = System.currentTimeMillis();
        if (!algorithm.isAsymmetric()) {
            byte[] keyBytes = new byte[algorithm.symmetricKeyBytes()];
            secureRandom.nextBytes(keyBytes);
            return new StoredVersion(versionNum, keyBytes, null, nowMs);
        }
        KeyPair keyPair = generateAsymmetricKeyPair(algorithm);
        byte[] privateEncoded = keyPair.getPrivate().getEncoded();
        String publicPem = toPublicKeyPem(keyPair.getPublic());
        return new StoredVersion(versionNum, privateEncoded, publicPem, nowMs);
    }

    private StoredVersion buildImportedVersion(int versionNum, KeyAlgorithm algorithm, byte[] rawMaterial) {
        long nowMs = System.currentTimeMillis();
        if (!algorithm.isAsymmetric()) {
            return new StoredVersion(versionNum, Arrays.copyOf(rawMaterial, rawMaterial.length), null, nowMs);
        }
        validateAsymmetricPkcs8(algorithm, rawMaterial);
        return new StoredVersion(versionNum, Arrays.copyOf(rawMaterial, rawMaterial.length), null, nowMs);
    }

    private KeyPair generateAsymmetricKeyPair(KeyAlgorithm algorithm) {
        try {
            return switch (algorithm) {
                case ED25519 -> KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
                case EC_P256_SHA256 -> {
                    KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
                    gen.initialize(new ECGenParameterSpec("secp256r1"), secureRandom);
                    yield gen.generateKeyPair();
                }
                case RSA_PSS_2048_SHA256, RSA_OAEP_2048_SHA256 -> {
                    KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
                    gen.initialize(2048, secureRandom);
                    yield gen.generateKeyPair();
                }
                default -> throw new InvalidKmsArgumentException("Not an asymmetric algorithm: " + algorithm);
            };
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Failed to generate key pair for " + algorithm, ex);
        }
    }

    private void validateAsymmetricPkcs8(KeyAlgorithm algorithm, byte[] pkcs8Bytes) {
        try {
            String jcaAlgo = switch (algorithm) {
                case ED25519 -> "Ed25519";
                case EC_P256_SHA256 -> "EC";
                case RSA_PSS_2048_SHA256, RSA_OAEP_2048_SHA256 -> "RSA";
                default -> throw new InvalidKmsArgumentException("Not an asymmetric algorithm: " + algorithm);
            };
            PrivateKey ignored = KeyFactory.getInstance(jcaAlgo).generatePrivate(new PKCS8EncodedKeySpec(pkcs8Bytes));
            Objects.requireNonNull(ignored);
        } catch (GeneralSecurityException ex) {
            throw new InvalidKmsArgumentException("Invalid PKCS#8 private key material for " + algorithm);
        }
    }

    private String toPublicKeyPem(PublicKey publicKey) {
        String b64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(publicKey.getEncoded());
        return "-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----";
    }

    private KeyProviderMaterialResult toMaterialResult(StoredKey key) {
        List<KeyVersionInfo> versionInfos = new ArrayList<>(key.versions.size());
        for (StoredVersion v : key.versions.values()) {
            boolean usable = v.available && v.version >= key.minDecryptionVersion;
            versionInfos.add(new KeyVersionInfo(v.version, usable, v.publicKeyPem, v.createdAtMs));
        }
        return new KeyProviderMaterialResult(
                key.keyRef,
                key.spec.purpose(),
                key.spec.algorithm(),
                key.spec.protectionLevel(),
                PROVIDER_ID,
                key.latestVersion,
                key.minDecryptionVersion,
                key.minEncryptionVersion,
                key.minAvailableVersion,
                key.deletionAllowed,
                false,
                key.imported,
                List.copyOf(versionInfos)
        );
    }

    private static final class StoredKey {
        private final String keyRef;
        private final KeySpec spec;
        private final boolean imported;
        private final boolean allowRotation;
        private final Map<Integer, StoredVersion> versions = new LinkedHashMap<>();

        private int latestVersion = 1;
        private int minDecryptionVersion = 1;
        private int minEncryptionVersion = 0;
        private int minAvailableVersion = 1;
        private boolean deletionAllowed;

        private StoredKey(
                String keyRef,
                KeySpec spec,
                boolean deletionAllowed,
                boolean imported,
                boolean allowRotation
        ) {
            this.keyRef = keyRef;
            this.spec = spec;
            this.deletionAllowed = deletionAllowed;
            this.imported = imported;
            this.allowRotation = allowRotation;
        }
    }

    private static final class StoredVersion {
        private final int version;
        private final String publicKeyPem;
        private final long createdAtMs;

        private byte[] material;
        private boolean available = true;

        private StoredVersion(int version, byte[] material, String publicKeyPem, long createdAtMs) {
            this.version = version;
            this.material = material;
            this.publicKeyPem = publicKeyPem;
            this.createdAtMs = createdAtMs;
        }

        private void zeroize() {
            if (material != null) {
                Arrays.fill(material, (byte) 0);
                material = null;
            }
            available = false;
        }
    }
}
