package com.kms.module.infrastructure.memory;

import com.kms.module.application.shared.dto.barrier.BarrierStatus;
import com.kms.module.application.shared.dto.key.KeyVersionInfo;
import com.kms.module.application.shared.dto.provider.AsymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricPublicKeyProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricSignProviderResult;
import com.kms.module.application.shared.dto.provider.DataKeyGeneratedProviderResult;
import com.kms.module.application.shared.dto.provider.KeyProviderListGottenResult;
import com.kms.module.application.shared.dto.provider.KeyProviderMaterialResult;
import com.kms.module.application.shared.dto.provider.MacSignProviderResult;
import com.kms.module.application.shared.dto.provider.MacVerifyProviderResult;
import com.kms.module.application.shared.dto.provider.RandomBytesProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricEncryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricRewrapProviderResult;
import com.kms.module.application.shared.exception.BarrierNotInitializedException;
import com.kms.module.application.shared.exception.BarrierSealedException;
import com.kms.module.application.shared.exception.IntegrityCheckFailedException;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.exception.KeyAlreadyExistsException;
import com.kms.module.application.shared.exception.KeyNotFoundException;
import com.kms.module.application.shared.exception.KeyVersionUnusableException;
import com.kms.module.application.shared.exception.PurposeMismatchException;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.crypto.JcaLocalSignatureVerifier;
import com.kms.module.infrastructure.crypto.PublicKeyFormatNormalizer;
import com.kms.module.infrastructure.crypto.PublicKeyFormatNormalizer.NormalizedPublicKey;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.PSSParameterSpec;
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
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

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
     * 使用指定對稱金鑰最新版本執行真實 JCA AEAD（AES-256-GCM 或 ChaCha20-Poly1305）加密。
     *
     * @param keyRef         邏輯金鑰路徑
     * @param plaintext      待加密明文敏感位元組
     * @param associatedData 確定性 AAD 位元組
     * @return {@link SymmetricEncryptProviderResult}
     */
    public synchronized SymmetricEncryptProviderResult encryptSymmetric(
            KeyRef keyRef,
            SecretBytes plaintext,
            byte[] associatedData
    ) {
        ensureBarrierUnsealed();
        StoredKey storedKey = requireSymmetricKey(keyRef);
        int targetVersion = storedKey.latestVersion;
        if (storedKey.minEncryptionVersion > 0 && targetVersion < storedKey.minEncryptionVersion) {
            throw new KeyVersionUnusableException("Key version is below minEncryptionVersion: " + storedKey.keyRef);
        }
        StoredVersion version = requireUsableVersion(storedKey, targetVersion);
        byte[] plaintextCopy = plaintext.copyOut();
        try {
            byte[] rawCiphertext = aeadEncrypt(storedKey.spec.algorithm(), version.material, plaintextCopy, associatedData);
            return new SymmetricEncryptProviderResult(rawCiphertext, targetVersion, PROVIDER_ID);
        } finally {
            Arrays.fill(plaintextCopy, (byte) 0);
        }
    }

    /**
     * 使用指定對稱金鑰與版本執行真實 JCA AEAD 解密並驗證完整性與 AAD。
     *
     * @param keyRef         邏輯金鑰路徑
     * @param keyVersion     密文版本號
     * @param rawCiphertext  原始引擎密文（{@code 12-byte nonce || ciphertext || 16-byte tag}）
     * @param associatedData 確定性 AAD 位元組
     * @return {@link SymmetricDecryptProviderResult}
     */
    public synchronized SymmetricDecryptProviderResult decryptSymmetric(
            KeyRef keyRef,
            int keyVersion,
            byte[] rawCiphertext,
            byte[] associatedData
    ) {
        ensureBarrierUnsealed();
        StoredKey storedKey = requireSymmetricKey(keyRef);
        StoredVersion version = requireDecryptionVersion(storedKey, keyVersion);
        byte[] decryptedBytes = aeadDecrypt(storedKey.spec.algorithm(), version.material, rawCiphertext, associatedData);
        try {
            SecretBytes secret = SecretBytes.fromBytes(decryptedBytes);
            return new SymmetricDecryptProviderResult(secret, keyVersion, PROVIDER_ID);
        } finally {
            Arrays.fill(decryptedBytes, (byte) 0);
        }
    }

    /**
     * 在記憶體引擎內部將同金鑰舊版密文重新以最新版本加密並立即清零中間明文。
     *
     * @param keyRef           邏輯金鑰路徑
     * @param sourceKeyVersion 原密文版本號
     * @param rawCiphertext    原原始密文
     * @param associatedData   確定性 AAD 位元組
     * @return {@link SymmetricRewrapProviderResult}
     */
    public synchronized SymmetricRewrapProviderResult rewrapSymmetric(
            KeyRef keyRef,
            int sourceKeyVersion,
            byte[] rawCiphertext,
            byte[] associatedData
    ) {
        ensureBarrierUnsealed();
        StoredKey storedKey = requireSymmetricKey(keyRef);
        StoredVersion sourceVersion = requireDecryptionVersion(storedKey, sourceKeyVersion);
        int latestVersion = storedKey.latestVersion;
        if (storedKey.minEncryptionVersion > 0 && latestVersion < storedKey.minEncryptionVersion) {
            throw new KeyVersionUnusableException("Key version is below minEncryptionVersion: " + storedKey.keyRef);
        }
        StoredVersion targetVersion = requireUsableVersion(storedKey, latestVersion);
        byte[] transientPlaintext = aeadDecrypt(
                storedKey.spec.algorithm(),
                sourceVersion.material,
                rawCiphertext,
                associatedData
        );
        try {
            byte[] reEncrypted = aeadEncrypt(
                    storedKey.spec.algorithm(),
                    targetVersion.material,
                    transientPlaintext,
                    associatedData
            );
            return new SymmetricRewrapProviderResult(reEncrypted, latestVersion, PROVIDER_ID);
        } finally {
            Arrays.fill(transientPlaintext, (byte) 0);
        }
    }

    /**
     * 產生一把全新 256-bit DEK 並以目標對稱金鑰最新版本包裹回傳（供信封與串流加密使用）。
     *
     * @param keyRef 外層 KEK 邏輯金鑰路徑
     * @return {@link DataKeyGeneratedProviderResult}
     */
    public synchronized DataKeyGeneratedProviderResult generateDataKey(KeyRef keyRef) {
        ensureBarrierUnsealed();
        requireSymmetricKey(keyRef);
        byte[] rawDek = new byte[32];
        secureRandom.nextBytes(rawDek);
        SecretBytes plaintextDek = SecretBytes.fromBytes(rawDek);
        Arrays.fill(rawDek, (byte) 0);
        try {
            SymmetricEncryptProviderResult wrapped = encryptSymmetric(keyRef, plaintextDek, new byte[0]);
            return new DataKeyGeneratedProviderResult(
                    plaintextDek,
                    wrapped.rawCiphertext(),
                    wrapped.keyVersion(),
                    PROVIDER_ID
            );
        } catch (RuntimeException ex) {
            plaintextDek.zeroize();
            throw ex;
        }
    }

    /**
     * 以指定對稱 KEK 與版本號解開密文 DEK 還原為明文 {@link SecretBytes}。
     *
     * @param keyRef       外層 KEK 邏輯金鑰路徑
     * @param keyVersion   包裹 DEK 時之 KEK 版本號
     * @param encryptedDek 密文 DEK 位元組
     * @return 明文 DEK 敏感位元組
     */
    public synchronized SecretBytes decryptDataKey(KeyRef keyRef, int keyVersion, byte[] encryptedDek) {
        SymmetricDecryptProviderResult unwrapped = decryptSymmetric(keyRef, keyVersion, encryptedDek, new byte[0]);
        return unwrapped.plaintext();
    }

    /**
     * 使用非對稱簽章金鑰私鑰執行數位簽章（支援 {@code ED25519}、{@code EC_P256_SHA256}、{@code RSA_PSS_2048_SHA256}）。
     *
     * @param keyRef    簽章金鑰邏輯路徑（可選含版本號；省略時使用最新版本）
     * @param data      待簽章原始資料或預雜湊摘要
     * @param prehashed 是否為預雜湊摘要
     * @return {@link AsymmetricSignProviderResult}
     */
    public synchronized AsymmetricSignProviderResult signAsymmetric(KeyRef keyRef, byte[] data, boolean prehashed) {
        ensureBarrierUnsealed();
        StoredKey storedKey = requireKey(keyRef);
        if (storedKey.spec.purpose() != KeyPurpose.ASYMMETRIC_SIGN) {
            throw new PurposeMismatchException(
                    "Key '" + storedKey.keyRef + "' has purpose " + storedKey.spec.purpose()
                            + " and cannot be used for ASYMMETRIC_SIGN"
            );
        }
        int targetVersion = keyRef.hasVersion() ? keyRef.version() : storedKey.latestVersion;
        StoredVersion version = requireDecryptionVersion(storedKey, targetVersion);
        KeyAlgorithm algo = storedKey.spec.algorithm();
        if (prehashed) {
            if (algo == KeyAlgorithm.ED25519) {
                throw new InvalidKmsArgumentException("ED25519 does not support prehashed signing");
            }
            if (data.length != 32) {
                throw new InvalidKmsArgumentException("Prehashed SHA-256 input must be exactly 32 bytes");
            }
            if (algo == KeyAlgorithm.RSA_PSS_2048_SHA256) {
                throw new InvalidKmsArgumentException("In-memory RSA-PSS signing requires raw message (prehashed=false)");
            }
        }
        try {
            PrivateKey privateKey = reconstructPrivateKey(algo, version.material);
            Signature signer = createSigner(algo, prehashed);
            signer.initSign(privateKey, secureRandom);
            signer.update(data);
            byte[] signatureBytes = signer.sign();
            return new AsymmetricSignProviderResult(signatureBytes, targetVersion, algo, PROVIDER_ID);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("In-memory asymmetric signing failed for " + algo, ex);
        }
    }

    /**
     * 取得指定非對稱金鑰版本（或最新版本）之標準化 X.509 PEM 與 DER 公鑰。
     *
     * @param keyRef 非對稱金鑰路徑（可選含版本號）
     * @return {@link AsymmetricPublicKeyProviderResult}
     */
    public synchronized AsymmetricPublicKeyProviderResult getPublicKey(KeyRef keyRef) {
        ensureBarrierUnsealed();
        StoredKey storedKey = requireKey(keyRef);
        if (!storedKey.spec.algorithm().isAsymmetric()) {
            throw new PurposeMismatchException(
                    "Key '" + storedKey.keyRef + "' is not an asymmetric key (" + storedKey.spec.algorithm() + ")"
            );
        }
        int targetVersion = keyRef.hasVersion() ? keyRef.version() : storedKey.latestVersion;
        StoredVersion version = requireDecryptionVersion(storedKey, targetVersion);
        if (version.publicKeyPem == null || version.publicKeyPem.isBlank()) {
            throw new KeyVersionUnusableException("Public key is unavailable for version " + targetVersion);
        }
        NormalizedPublicKey normalized = PublicKeyFormatNormalizer.normalize(
                version.publicKeyPem,
                storedKey.spec.algorithm()
        );
        return new AsymmetricPublicKeyProviderResult(
                targetVersion,
                storedKey.spec.algorithm(),
                storedKey.spec.purpose(),
                normalized.pem(),
                normalized.der(),
                PROVIDER_ID
        );
    }

    /**
     * 使用非對稱解密金鑰（{@code RSA_OAEP_2048_SHA256}）私鑰解密外部公鑰加密之密文。
     *
     * @param keyRef     非對稱解密金鑰路徑（可選含版本號）
     * @param ciphertext 經 RSA-OAEP-SHA256 公鑰加密後之密文位元組
     * @return {@link AsymmetricDecryptProviderResult}
     */
    public synchronized AsymmetricDecryptProviderResult asymmetricDecrypt(KeyRef keyRef, byte[] ciphertext) {
        ensureBarrierUnsealed();
        StoredKey storedKey = requireKey(keyRef);
        if (storedKey.spec.purpose() != KeyPurpose.ASYMMETRIC_DECRYPT) {
            throw new PurposeMismatchException(
                    "Key '" + storedKey.keyRef + "' has purpose " + storedKey.spec.purpose()
                            + " and cannot be used for ASYMMETRIC_DECRYPT"
            );
        }
        int targetVersion = keyRef.hasVersion() ? keyRef.version() : storedKey.latestVersion;
        StoredVersion version = requireDecryptionVersion(storedKey, targetVersion);
        try {
            PrivateKey privateKey = reconstructPrivateKey(storedKey.spec.algorithm(), version.material);
            Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            OAEPParameterSpec oaepSpec = new OAEPParameterSpec(
                    "SHA-256",
                    "MGF1",
                    MGF1ParameterSpec.SHA256,
                    PSource.PSpecified.DEFAULT
            );
            cipher.init(Cipher.DECRYPT_MODE, privateKey, oaepSpec);
            byte[] decrypted = cipher.doFinal(ciphertext);
            try {
                return new AsymmetricDecryptProviderResult(
                        SecretBytes.fromBytes(decrypted),
                        targetVersion,
                        storedKey.spec.algorithm(),
                        PROVIDER_ID
                );
            } finally {
                Arrays.fill(decrypted, (byte) 0);
            }
        } catch (GeneralSecurityException ex) {
            throw new IntegrityCheckFailedException("Asymmetric RSA-OAEP decryption failed", ex);
        }
    }

    /**
     * 記憶體引擎降級驗章實作（委派本地 JCA 驗章器）。
     *
     * @param keyRef    驗證金鑰路徑
     * @param data      待驗證資料
     * @param signature 數位簽章
     * @param prehashed 是否為預雜湊摘要
     * @return 驗章是否通過
     */
    public synchronized boolean verifyAsymmetricRemote(KeyRef keyRef, byte[] data, byte[] signature, boolean prehashed) {
        AsymmetricPublicKeyProviderResult pub = getPublicKey(keyRef);
        return new JcaLocalSignatureVerifier().verify(pub.der(), pub.algorithm(), data, signature, prehashed);
    }

    /**
     * 使用 MAC 金鑰計算 HMAC-SHA256 或 HMAC-SHA512 訊息驗證碼。
     *
     * @param keyRef MAC 金鑰邏輯路徑（可選含版本號；省略時使用最新版本）
     * @param data   原始資料位元組
     * @return {@link MacSignProviderResult}
     */
    public synchronized MacSignProviderResult macSign(KeyRef keyRef, byte[] data) {
        ensureBarrierUnsealed();
        StoredKey storedKey = requireMacKey(keyRef);
        int targetVersion = keyRef.hasVersion() ? keyRef.version() : storedKey.latestVersion;
        StoredVersion version = requireDecryptionVersion(storedKey, targetVersion);
        byte[] macBytes = computeHmac(storedKey.spec.algorithm(), version.material, data);
        return new MacSignProviderResult(macBytes, targetVersion, storedKey.spec.algorithm(), PROVIDER_ID);
    }

    /**
     * 使用 MAC 金鑰以常數時間比對（{@link MessageDigest#isEqual}）驗證 HMAC 標籤。
     *
     * @param keyRef MAC 金鑰邏輯路徑（可選含版本號以支援輪換期間驗證舊版）
     * @param data   原始資料位元組
     * @param mac    待驗證 MAC 標籤位元組
     * @return {@link MacVerifyProviderResult}
     */
    public synchronized MacVerifyProviderResult macVerify(KeyRef keyRef, byte[] data, byte[] mac) {
        ensureBarrierUnsealed();
        StoredKey storedKey = requireMacKey(keyRef);
        int targetVersion = keyRef.hasVersion() ? keyRef.version() : storedKey.latestVersion;
        StoredVersion version = requireDecryptionVersion(storedKey, targetVersion);
        byte[] expected = computeHmac(storedKey.spec.algorithm(), version.material, data);
        boolean valid = MessageDigest.isEqual(expected, mac);
        return new MacVerifyProviderResult(valid, targetVersion, storedKey.spec.algorithm(), PROVIDER_ID);
    }

    /**
     * 產生指定長度之密碼學安全隨機位元組並封裝於 {@link SecretBytes}。
     *
     * @param lengthBytes   欲產生之隨機位元組長度
     * @param entropySource 熵源名稱
     * @return {@link RandomBytesProviderResult}
     */
    public synchronized RandomBytesProviderResult generateRandomBytes(int lengthBytes, String entropySource) {
        ensureBarrierUnsealed();
        byte[] raw = new byte[lengthBytes];
        secureRandom.nextBytes(raw);
        try {
            return new RandomBytesProviderResult(SecretBytes.fromBytes(raw), entropySource, PROVIDER_ID);
        } finally {
            Arrays.fill(raw, (byte) 0);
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

    private PrivateKey reconstructPrivateKey(KeyAlgorithm algorithm, byte[] pkcs8Bytes)
            throws GeneralSecurityException {
        String jcaAlgo = switch (algorithm) {
            case ED25519 -> "Ed25519";
            case EC_P256_SHA256 -> "EC";
            case RSA_PSS_2048_SHA256, RSA_OAEP_2048_SHA256 -> "RSA";
            default -> throw new PurposeMismatchException("Not an asymmetric algorithm: " + algorithm);
        };
        return KeyFactory.getInstance(jcaAlgo).generatePrivate(new PKCS8EncodedKeySpec(pkcs8Bytes));
    }

    private Signature createSigner(KeyAlgorithm algorithm, boolean prehashed) throws GeneralSecurityException {
        return switch (algorithm) {
            case ED25519 -> Signature.getInstance("Ed25519");
            case EC_P256_SHA256 -> Signature.getInstance(prehashed ? "NONEwithECDSA" : "SHA256withECDSA");
            case RSA_PSS_2048_SHA256 -> {
                Signature sig = Signature.getInstance("RSASSA-PSS");
                sig.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                yield sig;
            }
            default -> throw new PurposeMismatchException("Unsupported signing algorithm: " + algorithm);
        };
    }

    private StoredKey requireMacKey(KeyRef keyRef) {
        StoredKey storedKey = requireKey(keyRef);
        if (storedKey.spec.purpose() != KeyPurpose.MAC) {
            throw new PurposeMismatchException(
                    "Key '" + storedKey.keyRef + "' has purpose " + storedKey.spec.purpose()
                            + " and cannot be used for MAC"
            );
        }
        return storedKey;
    }

    private byte[] computeHmac(KeyAlgorithm algorithm, byte[] keyMaterial, byte[] data) {
        try {
            String jcaMacAlgo = switch (algorithm) {
                case HMAC_SHA256 -> "HmacSHA256";
                case HMAC_SHA512 -> "HmacSHA512";
                default -> throw new PurposeMismatchException("Unsupported MAC algorithm: " + algorithm);
            };
            Mac mac = Mac.getInstance(jcaMacAlgo);
            mac.init(new SecretKeySpec(keyMaterial, jcaMacAlgo));
            return mac.doFinal(data);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("In-memory HMAC computation failed for " + algorithm, ex);
        }
    }

    private StoredKey requireKey(KeyRef keyRef) {
        StoredKey storedKey = keys.get(keyRef.canonicalKeyPath());
        if (storedKey == null) {
            throw new KeyNotFoundException("Key not found: " + keyRef.canonicalKeyPath());
        }
        return storedKey;
    }

    private StoredKey requireSymmetricKey(KeyRef keyRef) {
        StoredKey storedKey = requireKey(keyRef);
        if (storedKey.spec.purpose() != KeyPurpose.ENCRYPT_DECRYPT) {
            throw new PurposeMismatchException(
                    "Key '" + storedKey.keyRef + "' has purpose " + storedKey.spec.purpose()
                            + " and cannot be used for ENCRYPT_DECRYPT"
            );
        }
        return storedKey;
    }

    private StoredVersion requireUsableVersion(StoredKey storedKey, int versionNum) {
        StoredVersion version = storedKey.versions.get(versionNum);
        if (version == null || !version.available || version.material == null
                || versionNum < storedKey.minAvailableVersion) {
            throw new KeyVersionUnusableException(
                    "Key version " + versionNum + " is unavailable or trimmed for key: " + storedKey.keyRef
            );
        }
        return version;
    }

    private StoredVersion requireDecryptionVersion(StoredKey storedKey, int versionNum) {
        if (versionNum < storedKey.minDecryptionVersion) {
            throw new KeyVersionUnusableException(
                    "Key version " + versionNum + " is below minDecryptionVersion ("
                            + storedKey.minDecryptionVersion + ") for key: " + storedKey.keyRef
            );
        }
        return requireUsableVersion(storedKey, versionNum);
    }

    private byte[] aeadEncrypt(KeyAlgorithm algorithm, byte[] keyMaterial, byte[] plaintext, byte[] aad) {
        try {
            byte[] nonce = new byte[12];
            secureRandom.nextBytes(nonce);
            Cipher cipher = initAeadCipher(Cipher.ENCRYPT_MODE, algorithm, keyMaterial, nonce);
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            byte[] encrypted = cipher.doFinal(plaintext);
            byte[] combined = new byte[nonce.length + encrypted.length];
            System.arraycopy(nonce, 0, combined, 0, nonce.length);
            System.arraycopy(encrypted, 0, combined, nonce.length, encrypted.length);
            return combined;
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("In-memory AEAD encryption failed for " + algorithm, ex);
        }
    }

    private byte[] aeadDecrypt(KeyAlgorithm algorithm, byte[] keyMaterial, byte[] rawCiphertext, byte[] aad) {
        if (rawCiphertext == null || rawCiphertext.length < 28) {
            throw new IntegrityCheckFailedException("Malformed symmetric ciphertext payload");
        }
        byte[] nonce = Arrays.copyOfRange(rawCiphertext, 0, 12);
        byte[] body = Arrays.copyOfRange(rawCiphertext, 12, rawCiphertext.length);
        try {
            Cipher cipher = initAeadCipher(Cipher.DECRYPT_MODE, algorithm, keyMaterial, nonce);
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(body);
        } catch (AEADBadTagException ex) {
            throw new IntegrityCheckFailedException("Ciphertext authentication failed or AAD mismatch", ex);
        } catch (GeneralSecurityException ex) {
            throw new IntegrityCheckFailedException("Symmetric decryption integrity check failed", ex);
        }
    }

    private Cipher initAeadCipher(int mode, KeyAlgorithm algorithm, byte[] keyMaterial, byte[] nonce)
            throws GeneralSecurityException {
        if (algorithm == KeyAlgorithm.AES_256_GCM) {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            AlgorithmParameterSpec paramSpec = new GCMParameterSpec(128, nonce);
            cipher.init(mode, new SecretKeySpec(keyMaterial, "AES"), paramSpec);
            return cipher;
        }
        if (algorithm == KeyAlgorithm.CHACHA20_POLY1305) {
            Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
            cipher.init(mode, new SecretKeySpec(keyMaterial, "ChaCha20"), new IvParameterSpec(nonce));
            return cipher;
        }
        throw new PurposeMismatchException("Unsupported symmetric AEAD algorithm: " + algorithm);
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
