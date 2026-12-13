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
 * 記憶體內金鑰儲存庫與密碼學運算引擎（供本機零依賴開發、Conformance 測試與單元測試使用）。
 *
 * <p>本類別同時支撐模組 02 至 06 的記憶體引擎底層實作，涵蓋：
 * <ul>
 * <li>模組 02：金鑰生命週期管理（建立、查詢、列表、輪換、版本策略／刪除保護設定、舊版裁剪、清除與 BYOK 匯入）。</li>
 * <li>模組 03：對稱 AEAD 加密、解密與同金鑰零明文外洩重包（Rewrap）。</li>
 * <li>模組 04：信封加密用 256-bit 資料金鑰（DEK）產生與解包。</li>
 * <li>模組 05：非對稱數位簽章、公鑰匯出、降級驗章與 RSA-OAEP-SHA256 私鑰解密。</li>
 * <li>模組 06：HMAC-SHA256／HMAC-SHA512 簽章驗證與密碼學安全隨機數（CSPRNG）產生。</li>
 * </ul>
 *
 * <p>安全性與併發保證：
 * <ul>
 * <li>與 {@link InMemoryBarrierStore} 緊密連動：當保險箱處於 {@code UNINITIALIZED} 或 {@code SEALED}
 * 狀態時，透過 {@link #ensureBarrierUnsealed()} 一律拒絕存取金鑰與密碼學運算。</li>
 * <li>所有對外方法皆標註 {@code synchronized} 以確保多執行緒併發操作金鑰表與版本狀態時之原子性。</li>
 * <li>使用 JDK 標準 JCA 產生真實金鑰材料，並在裁剪舊版、清除金鑰與所有暫存明文／DEK／BYOK 緩衝區退出時
 * 強制以 {@code 0x00} 覆寫記憶體（Zeroize）。</li>
 * </ul>
 */
public class InMemoryKeyStore {

    /**
     * 本記憶體引擎回報給上層與密文信封的 Provider 識別代號。
     */
    private static final String PROVIDER_ID = "in-memory";

    /**
     * 關聯之記憶體保險箱儲存庫；每次金鑰與密碼學操作前皆須檢查其是否已解封。
     */
    private final InMemoryBarrierStore barrierStore;

    /**
     * 密碼學安全隨機數產生器（CSPRNG），用於產生對稱金鑰、DEK、AEAD Nonce、非對稱金鑰對與亂數輸出。
     */
    private final SecureRandom secureRandom = new SecureRandom();

    /**
     * 以正規化金鑰路徑（{@link KeyRef#canonicalKeyPath()}）為鍵之有序金鑰儲存表，
     * 採用 {@link TreeMap} 以確保列表結果自然排序一致。
     */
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
     * @param spec            金鑰規格（含用途、演算法與保護等級）
     * @param deletionAllowed 是否允許日後執行不可逆清除
     * @return 建立後之完整金鑰載體
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     * @throws KeyAlreadyExistsException      若相同正規化路徑之金鑰已存在
     */
    public synchronized KeyProviderMaterialResult createKey(KeyRef keyRef, KeySpec spec, boolean deletionAllowed) {
        ensureBarrierUnsealed();
        String path = keyRef.canonicalKeyPath();
        if (keys.containsKey(path)) {
            throw new KeyAlreadyExistsException("Key already exists: " + path);
        }

        // KMS 原生建立之金鑰預設標記為 imported=false 且允許輪換（allowRotation=true）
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
     * @return 若存在回傳金鑰載體；不存在時回傳 {@link Optional#empty()}
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     */
    public synchronized Optional<KeyProviderMaterialResult> getKey(KeyRef keyRef) {
        ensureBarrierUnsealed();
        StoredKey storedKey = keys.get(keyRef.canonicalKeyPath());
        return Optional.ofNullable(storedKey).map(this::toMaterialResult);
    }

    /**
     * 列出符合選填前綴條件之金鑰路徑清單。
     *
     * @param prefixFilter 路徑前綴過濾條件（為 {@code null} 或空白時回傳全部金鑰）
     * @return 依自然字典序排列之金鑰路徑清單載體
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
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
     * 輪換金鑰並產生遞增之最新版本金鑰材料（舊版本仍保留供歷史密文解密或驗章使用）。
     *
     * @param keyRef 邏輯金鑰路徑
     * @return 輪換後之完整金鑰載體
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     * @throws KeyNotFoundException           若目標金鑰不存在
     * @throws InvalidKmsArgumentException    若該 BYOK 金鑰停用自動輪換（{@code allowRotation = false}）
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
     * 更新金鑰版本門檻與刪除保護組態（僅更新非 {@code null} 的欄位）。
     *
     * @param keyRef               邏輯金鑰路徑
     * @param minDecryptionVersion 最低允許解密／驗章版本（可為 {@code null} 表示不變更）
     * @param minEncryptionVersion 最低允許加密版本（可為 {@code null} 表示不變更）
     * @param deletionAllowed      是否允許刪除（可為 {@code null} 表示不變更）
     * @return 更新後之完整金鑰載體
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     * @throws KeyNotFoundException           若目標金鑰不存在
     * @throws InvalidKmsArgumentException    若設定之版本門檻超過 {@code latestVersion} 或低於 {@code minAvailableVersion}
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
     * 裁剪並永久抹除低於指定門檻之舊版本材料（單調遞增，不可回退）。
     *
     * @param keyRef              邏輯金鑰路徑
     * @param minAvailableVersion 最低保留版本號
     * @return 裁剪後之完整金鑰載體
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     * @throws KeyNotFoundException           若目標金鑰不存在
     * @throws InvalidKmsArgumentException    若目標版本超過 {@code latestVersion} 或低於既有 {@code minAvailableVersion}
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

        // 對所有低於門檻的歷史版本執行實體記憶體清零（Zeroize）並標記為不可用
        for (StoredVersion version : storedKey.versions.values()) {
            if (version.version < minAvailableVersion) {
                version.zeroize();
            }
        }
        storedKey.minAvailableVersion = minAvailableVersion;
        // 若最低解密版本原本低於新裁剪門檻，同步抬升以維持策略一致性
        if (storedKey.minDecryptionVersion < minAvailableVersion) {
            storedKey.minDecryptionVersion = minAvailableVersion;
        }
        return toMaterialResult(storedKey);
    }

    /**
     * 不可逆清除整把邏輯金鑰（須先透過 {@link #updateKeyConfig} 開啟 {@code deletionAllowed = true}）。
     *
     * @param keyRef 邏輯金鑰路徑
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     * @throws KeyNotFoundException           若目標金鑰不存在
     * @throws KeyVersionUnusableException    若金鑰尚未解除刪除保護（{@code deletionAllowed = false}）
     */
    public synchronized void purgeKey(KeyRef keyRef) {
        ensureBarrierUnsealed();
        StoredKey storedKey = requireKey(keyRef);
        if (!storedKey.deletionAllowed) {
            throw new KeyVersionUnusableException(
                    "Deletion is not allowed for key (enable deletionAllowed first): " + storedKey.keyRef
            );
        }
        // 移除索引前先將每一版本的金鑰材料全部覆寫為 0x00，避免敏感位元組殘留於堆積記憶體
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
     * @param rawMaterial   外部原始金鑰材料（對稱／MAC 為原始位元組；非對稱為 PKCS#8 DER 私鑰）
     * @param allowRotation 是否允許後續透過 {@link #rotateKey(KeyRef)} 進行輪換
     * @return 匯入後之完整金鑰載體
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     * @throws KeyAlreadyExistsException      若目標路徑已存在非 BYOK 原生金鑰
     * @throws InvalidKmsArgumentException    若後續匯入版本規格不符或 PKCS#8 私鑰格式不合法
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
            // 無論匯入成功或驗證失敗，皆於離開前清零暫存之原始金鑰材料副本
            Arrays.fill(materialCopy, (byte) 0);
        }
    }

    /**
     * 使用指定對稱金鑰最新版本執行真實 JCA AEAD（AES-256-GCM 或 ChaCha20-Poly1305）加密。
     *
     * @param keyRef         邏輯金鑰路徑
     * @param plaintext      待加密明文敏感位元組
     * @param associatedData 確定性 AAD（Additional Authenticated Data）位元組
     * @return {@link SymmetricEncryptProviderResult}（含 {@code 12-byte nonce || ciphertext || 16-byte tag}）
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     * @throws KeyNotFoundException           若目標金鑰不存在
     * @throws PurposeMismatchException       若金鑰用途非 {@link KeyPurpose#ENCRYPT_DECRYPT}
     * @throws KeyVersionUnusableException    若最新版本低於 {@code minEncryptionVersion} 或材料不可用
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
            // 加密完成或失敗後立即清零暫存明文副本
            Arrays.fill(plaintextCopy, (byte) 0);
        }
    }

    /**
     * 使用指定對稱金鑰與版本執行真實 JCA AEAD 解密並驗證完整性與 AAD。
     *
     * @param keyRef         邏輯金鑰路徑
     * @param keyVersion     密文版本號
     * @param rawCiphertext  原始引擎密文（格式：{@code 12-byte nonce || ciphertext || 16-byte tag}）
     * @param associatedData 確定性 AAD 位元組（必須與加密時完全一致）
     * @return {@link SymmetricDecryptProviderResult}
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     * @throws KeyNotFoundException           若目標金鑰不存在
     * @throws PurposeMismatchException       若金鑰用途非 {@link KeyPurpose#ENCRYPT_DECRYPT}
     * @throws KeyVersionUnusableException    若指定版本低於 {@code minDecryptionVersion} 或已被裁剪
     * @throws IntegrityCheckFailedException  若密文格式損毀、認證標籤驗證失敗或 AAD 不符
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
            // SecretBytes 內部已持有獨立副本，此處立即清零暫存明文陣列
            Arrays.fill(decryptedBytes, (byte) 0);
        }
    }

    /**
     * 在記憶體引擎內部將同金鑰舊版密文重新以最新版本加密，全程不將中間明文回傳至呼叫端並於完成後立即清零。
     *
     * @param keyRef           邏輯金鑰路徑
     * @param sourceKeyVersion 原密文版本號
     * @param rawCiphertext    原原始密文
     * @param associatedData   確定性 AAD 位元組
     * @return {@link SymmetricRewrapProviderResult}
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     * @throws KeyNotFoundException           若目標金鑰不存在
     * @throws PurposeMismatchException       若金鑰用途非 {@link KeyPurpose#ENCRYPT_DECRYPT}
     * @throws KeyVersionUnusableException    若來源版本不可解密或最新版本低於 {@code minEncryptionVersion}
     * @throws IntegrityCheckFailedException  若原密文驗證失敗或 AAD 不符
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
            // 確保引擎內部解出之暫存明文在重包完成或拋出例外後立即清零
            Arrays.fill(transientPlaintext, (byte) 0);
        }
    }

    /**
     * 產生一把全新 256-bit DEK 並以目標對稱金鑰最新版本包裹回傳（供模組 04 信封與串流加密使用）。
     *
     * @param keyRef 外層 KEK 邏輯金鑰路徑
     * @return {@link DataKeyGeneratedProviderResult}（同時含明文 DEK 與受 KEK 包裹之密文 DEK）
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     * @throws KeyNotFoundException           若外層 KEK 不存在
     * @throws PurposeMismatchException       若外層 KEK 用途非 {@link KeyPurpose#ENCRYPT_DECRYPT}
     * @throws KeyVersionUnusableException    若外層 KEK 最新版本不可用於加密
     */
    public synchronized DataKeyGeneratedProviderResult generateDataKey(KeyRef keyRef) {
        ensureBarrierUnsealed();
        requireSymmetricKey(keyRef);
        // 產生 32-byte（256-bit）資料金鑰並立即將暫存陣列清零
        byte[] rawDek = new byte[32];
        secureRandom.nextBytes(rawDek);
        SecretBytes plaintextDek = SecretBytes.fromBytes(rawDek);
        Arrays.fill(rawDek, (byte) 0);
        try {
            // 使用空 AAD 以 KEK 最新版本包裹 DEK；若包裹過程失敗須立刻清零已產生的 plaintextDek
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
     * @return 明文 DEK 敏感位元組（呼叫端應於使用完畢後關閉／清零）
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     * @throws KeyNotFoundException           若外層 KEK 不存在
     * @throws PurposeMismatchException       若外層 KEK 用途非 {@link KeyPurpose#ENCRYPT_DECRYPT}
     * @throws KeyVersionUnusableException    若指定 KEK 版本低於解密門檻或已裁剪
     * @throws IntegrityCheckFailedException  若密文 DEK 遭竄改或與指定 KEK 版本不匹配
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
     * @param prehashed 是否為預雜湊摘要（僅 {@code EC_P256_SHA256} 支援 32-byte SHA-256 預雜湊）
     * @return {@link AsymmetricSignProviderResult}
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     * @throws KeyNotFoundException           若目標金鑰不存在
     * @throws PurposeMismatchException       若金鑰用途非 {@link KeyPurpose#ASYMMETRIC_SIGN}
     * @throws KeyVersionUnusableException    若目標版本不可用
     * @throws InvalidKmsArgumentException    若演算法不支援預雜湊或摘要長度不為 32 bytes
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
        // 驗證預雜湊限制：PureEd25519 與 JCA RSASSA-PSS 均要求傳入原始訊息；ECDSA 預雜湊則必為 32-byte SHA-256 摘要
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
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     * @throws KeyNotFoundException           若目標金鑰不存在
     * @throws PurposeMismatchException       若目標金鑰並非非對稱演算法
     * @throws KeyVersionUnusableException    若目標版本不可用或缺少公鑰（例如未推導公鑰之匯入私鑰）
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
     * @param ciphertext 經 RSA-OAEP-SHA256（含 MGF1-SHA256）公鑰加密後之密文位元組
     * @return {@link AsymmetricDecryptProviderResult}
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     * @throws KeyNotFoundException           若目標金鑰不存在
     * @throws PurposeMismatchException       若金鑰用途非 {@link KeyPurpose#ASYMMETRIC_DECRYPT}
     * @throws KeyVersionUnusableException    若目標版本不可用
     * @throws IntegrityCheckFailedException  若密文解密失敗或 OAEP 填補驗證不通過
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
            // 明確指定 OAEP 雜湊與 MGF1 皆為 SHA-256，避免 JDK 預設將 MGF1 退回 SHA-1 導致跨平台不相容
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
     * 記憶體引擎降級驗章實作（委派本地 JCA 驗章器 {@link JcaLocalSignatureVerifier}）。
     *
     * @param keyRef    驗證金鑰路徑（可選含版本號）
     * @param data      待驗證原始資料或預雜湊摘要
     * @param signature 數位簽章位元組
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
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     * @throws KeyNotFoundException           若目標金鑰不存在
     * @throws PurposeMismatchException       若金鑰用途非 {@link KeyPurpose#MAC}
     * @throws KeyVersionUnusableException    若目標版本不可用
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
     * 使用 MAC 金鑰以常數時間比對（{@link MessageDigest#isEqual}）驗證 HMAC 標籤，防止時序側通道攻擊（Timing Attack）。
     *
     * @param keyRef MAC 金鑰邏輯路徑（可選含版本號以支援輪換期間驗證舊版）
     * @param data   原始資料位元組
     * @param mac    待驗證 MAC 標籤位元組
     * @return {@link MacVerifyProviderResult}
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     * @throws KeyNotFoundException           若目標金鑰不存在
     * @throws PurposeMismatchException       若金鑰用途非 {@link KeyPurpose#MAC}
     * @throws KeyVersionUnusableException    若目標版本不可用
     */
    public synchronized MacVerifyProviderResult macVerify(KeyRef keyRef, byte[] data, byte[] mac) {
        ensureBarrierUnsealed();
        StoredKey storedKey = requireMacKey(keyRef);
        int targetVersion = keyRef.hasVersion() ? keyRef.version() : storedKey.latestVersion;
        StoredVersion version = requireDecryptionVersion(storedKey, targetVersion);
        byte[] expected = computeHmac(storedKey.spec.algorithm(), version.material, data);
        // 採用常數時間比對避免透過回應延遲推敲出正確 HMAC 位元組
        boolean valid = MessageDigest.isEqual(expected, mac);
        return new MacVerifyProviderResult(valid, targetVersion, storedKey.spec.algorithm(), PROVIDER_ID);
    }

    /**
     * 產生指定長度之密碼學安全隨機位元組並封裝於 {@link SecretBytes}。
     *
     * @param lengthBytes   欲產生之隨機位元組長度
     * @param entropySource 熵源名稱（供審計與回應標示來源）
     * @return {@link RandomBytesProviderResult}
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     */
    public synchronized RandomBytesProviderResult generateRandomBytes(int lengthBytes, String entropySource) {
        ensureBarrierUnsealed();
        byte[] raw = new byte[lengthBytes];
        secureRandom.nextBytes(raw);
        try {
            return new RandomBytesProviderResult(SecretBytes.fromBytes(raw), entropySource, PROVIDER_ID);
        } finally {
            // 轉交給 SecretBytes 後立即清零區域緩衝區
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

    /**
     * 依演算法將儲存的 PKCS#8 DER 位元組還原為 JCA {@link PrivateKey} 物件。
     *
     * @param algorithm  非對稱金鑰演算法
     * @param pkcs8Bytes PKCS#8 DER 編碼私鑰位元組
     * @return 還原後之 JCA 私鑰
     * @throws GeneralSecurityException 若 JCA KeyFactory 解析私鑰失敗
     * @throws PurposeMismatchException 若演算法並非非對稱類型
     */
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

    /**
     * 依非對稱簽章演算法與預雜湊旗標建立對應的 JCA {@link Signature} 實例。
     *
     * <p>其中 {@code RSA_PSS_2048_SHA256} 明確設定 {@code SHA-256 / MGF1-SHA256 / saltLength=32 / trailerField=1}，
     * 與 OpenBao Transit 引擎的 {@code salt_length=hash} 規範保持一致。
     *
     * @param algorithm 非對稱簽章演算法
     * @param prehashed 是否為預雜湊輸入（ECDSA 預雜湊採 {@code NONEwithECDSA}）
     * @return 已配置參數之 JCA 簽章器
     * @throws GeneralSecurityException 若 JVM 不支援指定簽章演算法或參數設定失敗
     * @throws PurposeMismatchException 若演算法不支援簽章用途
     */
    private Signature createSigner(KeyAlgorithm algorithm, boolean prehashed) throws GeneralSecurityException {
        return switch (algorithm) {
            case ED25519 -> Signature.getInstance("Ed25519");
            case EC_P256_SHA256 -> Signature.getInstance(prehashed ? "NONEwithECDSA" : "SHA256withECDSA");
            case RSA_PSS_2048_SHA256 -> {
                Signature sig = Signature.getInstance("RSASSA-PSS");
                // saltLength=32 bytes（等同 SHA-256 摘要長度），trailerField=1（PKCS#1 v2.1 標準值 0xBC）
                sig.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                yield sig;
            }
            default -> throw new PurposeMismatchException("Unsupported signing algorithm: " + algorithm);
        };
    }

    /**
     * 查驗目標金鑰存在且用途為 {@link KeyPurpose#MAC}。
     *
     * @param keyRef 邏輯金鑰路徑
     * @return 符合 MAC 用途之儲存金鑰物件
     * @throws KeyNotFoundException     若金鑰不存在
     * @throws PurposeMismatchException 若金鑰用途不符
     */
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

    /**
     * 使用 JCA {@link Mac} 計算輸入資料的 HMAC-SHA256 或 HMAC-SHA512 驗證碼。
     *
     * @param algorithm   HMAC 演算法
     * @param keyMaterial 原始 HMAC 金鑰材料位元組
     * @param data        待計算之訊息位元組
     * @return 計算完成之 MAC 標籤位元組
     * @throws PurposeMismatchException 若演算法不屬於 HMAC 類型
     * @throws IllegalStateException    若 JCA MAC 運算發生異常
     */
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

    /**
     * 依正規化路徑取得金鑰，若不存在則拋出 {@link KeyNotFoundException}。
     *
     * @param keyRef 邏輯金鑰路徑
     * @return 儲存金鑰物件
     * @throws KeyNotFoundException 若目標路徑無對應金鑰
     */
    private StoredKey requireKey(KeyRef keyRef) {
        StoredKey storedKey = keys.get(keyRef.canonicalKeyPath());
        if (storedKey == null) {
            throw new KeyNotFoundException("Key not found: " + keyRef.canonicalKeyPath());
        }
        return storedKey;
    }

    /**
     * 查驗目標金鑰存在且用途為 {@link KeyPurpose#ENCRYPT_DECRYPT}。
     *
     * @param keyRef 邏輯金鑰路徑
     * @return 符合對稱加解密用途之儲存金鑰物件
     * @throws KeyNotFoundException     若金鑰不存在
     * @throws PurposeMismatchException 若金鑰用途不符
     */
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

    /**
     * 查驗指定版本存在、尚未被裁剪且底層材料未清零。
     *
     * @param storedKey  儲存金鑰物件
     * @param versionNum 目標版本號
     * @return 可用之版本物件
     * @throws KeyVersionUnusableException 若版本不存在、低於 {@code minAvailableVersion} 或已清零
     */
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

    /**
     * 查驗指定版本滿足 {@code minDecryptionVersion} 策略門檻且底層材料仍可用。
     *
     * @param storedKey  儲存金鑰物件
     * @param versionNum 目標版本號
     * @return 允許用於解密／簽驗／MAC 之版本物件
     * @throws KeyVersionUnusableException 若版本低於 {@code minDecryptionVersion} 或已被裁剪
     */
    private StoredVersion requireDecryptionVersion(StoredKey storedKey, int versionNum) {
        if (versionNum < storedKey.minDecryptionVersion) {
            throw new KeyVersionUnusableException(
                    "Key version " + versionNum + " is below minDecryptionVersion ("
                            + storedKey.minDecryptionVersion + ") for key: " + storedKey.keyRef
            );
        }
        return requireUsableVersion(storedKey, versionNum);
    }

    /**
     * 執行真實 JCA AEAD 加密，每次加密皆產生全新 12-byte（96-bit）隨機 Nonce，
     * 並將輸出打包為 {@code 12-byte nonce || ciphertext || 16-byte authentication tag} 格式。
     *
     * @param algorithm   對稱 AEAD 演算法（AES-256-GCM 或 ChaCha20-Poly1305）
     * @param keyMaterial 256-bit 對稱金鑰材料
     * @param plaintext   明文位元組
     * @param aad         選填之附加驗證資料（AAD）
     * @return 串接 Nonce、密文與認證標籤後之位元組陣列
     * @throws IllegalStateException 若 JCA 加密過程發生非預期錯誤
     */
    private byte[] aeadEncrypt(KeyAlgorithm algorithm, byte[] keyMaterial, byte[] plaintext, byte[] aad) {
        try {
            // 每次加密產生獨立 96-bit 隨機 Nonce，確保同金鑰下不重複使用 (Key, Nonce) 配對
            byte[] nonce = new byte[12];
            secureRandom.nextBytes(nonce);
            Cipher cipher = initAeadCipher(Cipher.ENCRYPT_MODE, algorithm, keyMaterial, nonce);
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            // JCA AEAD Cipher.doFinal 輸出為 (ciphertext || 16-byte auth tag)
            byte[] encrypted = cipher.doFinal(plaintext);
            byte[] combined = new byte[nonce.length + encrypted.length];
            System.arraycopy(nonce, 0, combined, 0, nonce.length);
            System.arraycopy(encrypted, 0, combined, nonce.length, encrypted.length);
            return combined;
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("In-memory AEAD encryption failed for " + algorithm, ex);
        }
    }

    /**
     * 執行真實 JCA AEAD 解密，拆解前 12 bytes 作為 Nonce，並驗證 16-byte 認證標籤與 AAD 完整性。
     *
     * @param algorithm     對稱 AEAD 演算法
     * @param keyMaterial   256-bit 對稱金鑰材料
     * @param rawCiphertext 原始密文（最少 28 bytes：12-byte nonce + 16-byte tag）
     * @param aad           附加驗證資料（必須與加密時完全一致）
     * @return 解密還原之明文位元組
     * @throws IntegrityCheckFailedException 若密文長度不足、標籤驗證失敗或 AAD 不符
     */
    private byte[] aeadDecrypt(KeyAlgorithm algorithm, byte[] keyMaterial, byte[] rawCiphertext, byte[] aad) {
        // 合法 AEAD 密文至少需包含 12-byte nonce 與 16-byte authentication tag（共 28 bytes）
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

    /**
     * 初始化對稱 AEAD {@link Cipher} 實例（AES-256-GCM 採用 128-bit 認證標籤；ChaCha20-Poly1305 採用 96-bit Nonce）。
     *
     * @param mode        {@link Cipher#ENCRYPT_MODE} 或 {@link Cipher#DECRYPT_MODE}
     * @param algorithm   對稱 AEAD 演算法
     * @param keyMaterial 金鑰材料位元組
     * @param nonce       12-byte Nonce
     * @return 已完成初始化之 {@link Cipher}
     * @throws GeneralSecurityException 若 JCA 初始化失敗
     * @throws PurposeMismatchException 若演算法不屬於支援之對稱 AEAD 演算法
     */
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

    /**
     * 保險箱門衛檢查（Barrier Gatekeeping）：確保關聯的 {@link InMemoryBarrierStore} 已初始化且處於解封狀態。
     *
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     */
    private void ensureBarrierUnsealed() {
        BarrierStatus status = barrierStore.getStatus().status();
        if (status == BarrierStatus.UNINITIALIZED) {
            throw new BarrierNotInitializedException("Barrier must be initialized before accessing keys");
        }
        if (status != BarrierStatus.UNSEALED) {
            throw new BarrierSealedException("Barrier is sealed; unseal before accessing keys");
        }
    }

    /**
     * 依演算法動態產生單一版本的全新金鑰材料（對稱／MAC 產生安全亂數；非對稱產生 JCA 金鑰對並匯出 X.509 PEM 公鑰）。
     *
     * @param versionNum 版本號
     * @param algorithm  金鑰演算法
     * @return 新建立之 {@link StoredVersion}
     */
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

    /**
     * 依 BYOK 外部匯入材料建構單一版本；若為非對稱演算法會先驗證 PKCS#8 私鑰格式合法性。
     *
     * @param versionNum  版本號
     * @param algorithm   金鑰演算法
     * @param rawMaterial 外部原始金鑰材料位元組
     * @return 新建立之 {@link StoredVersion}（持有獨立防禦性副本）
     * @throws InvalidKmsArgumentException 若非對稱私鑰不符合 PKCS#8 格式
     */
    private StoredVersion buildImportedVersion(int versionNum, KeyAlgorithm algorithm, byte[] rawMaterial) {
        long nowMs = System.currentTimeMillis();
        if (!algorithm.isAsymmetric()) {
            return new StoredVersion(versionNum, Arrays.copyOf(rawMaterial, rawMaterial.length), null, nowMs);
        }
        validateAsymmetricPkcs8(algorithm, rawMaterial);
        return new StoredVersion(versionNum, Arrays.copyOf(rawMaterial, rawMaterial.length), null, nowMs);
    }

    /**
     * 使用 JCA {@link KeyPairGenerator} 產生非對稱金鑰對（Ed25519、NIST P-256／secp256r1 或 RSA 2048-bit）。
     *
     * @param algorithm 非對稱金鑰演算法
     * @return 新產生之 {@link KeyPair}
     * @throws InvalidKmsArgumentException 若演算法不屬於非對稱類型
     * @throws IllegalStateException       若 JCA 金鑰對產生失敗
     */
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

    /**
     * 驗證外部 BYOK 匯入之非對稱私鑰是否能被對應演算法的 JCA {@link KeyFactory} 以 PKCS#8 DER 規格正確解析。
     *
     * @param algorithm  非對稱金鑰演算法
     * @param pkcs8Bytes 待驗證之 PKCS#8 DER 位元組
     * @throws InvalidKmsArgumentException 若演算法非非對稱類型或 PKCS#8 私鑰格式無效
     */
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

    /**
     * 將 JCA {@link PublicKey}（X.509 SubjectPublicKeyInfo DER）格式化為每行 64 字元的標準 PEM 字串。
     *
     * @param publicKey JCA 公鑰物件
     * @return 標準 PEM 格式公鑰字串
     */
    private String toPublicKeyPem(PublicKey publicKey) {
        String b64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(publicKey.getEncoded());
        return "-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----";
    }

    /**
     * 將內部 {@link StoredKey} 轉換為對外回傳的不可變 {@link KeyProviderMaterialResult}（不含任何私密金鑰位元組）。
     *
     * @param key 內部儲存金鑰物件
     * @return 標準化之 Provider 金鑰中繼資料載體
     */
    private KeyProviderMaterialResult toMaterialResult(StoredKey key) {
        List<KeyVersionInfo> versionInfos = new ArrayList<>(key.versions.size());
        for (StoredVersion v : key.versions.values()) {
            // 僅當版本尚未裁剪清零且不低於 minDecryptionVersion 時，對外標示為可用（usable=true）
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

    /**
     * 記憶體內單一邏輯金鑰之內部狀態聚合，封裝金鑰規格、策略門檻與所有版本材料表。
     */
    private static final class StoredKey {

        /**
         * 正規化邏輯金鑰路徑（如 {@code keys/orders-payment-kek}）。
         */
        private final String keyRef;

        /**
         * 金鑰規格（用途、演算法、保護等級）。
         */
        private final KeySpec spec;

        /**
         * 是否為外部匯入之 BYOK 金鑰。
         */
        private final boolean imported;

        /**
         * 是否允許透過 {@link InMemoryKeyStore#rotateKey(KeyRef)} 輪換產生新版本。
         */
        private final boolean allowRotation;

        /**
         * 版本號對映 {@link StoredVersion} 之有序版本表（維持建立順序）。
         */
        private final Map<Integer, StoredVersion> versions = new LinkedHashMap<>();

        /**
         * 目前最新金鑰版本號，預設自 1 起跳並隨輪換或 BYOK 匯入遞增。
         */
        private int latestVersion = 1;

        /**
         * 最低允許用於解密／簽驗／MAC 運算之版本號門檻。
         */
        private int minDecryptionVersion = 1;

        /**
         * 最低允許用於加密之版本號門檻（{@code 0} 代表未設限）。
         */
        private int minEncryptionVersion = 0;

        /**
         * 最低實體保留版本號；低於此門檻之舊版本材料皆已執行清零裁剪。
         */
        private int minAvailableVersion = 1;

        /**
         * 刪除保護開關；須設為 {@code true} 方可執行 {@link InMemoryKeyStore#purgeKey(KeyRef)}。
         */
        private boolean deletionAllowed;

        /**
         * 建立邏輯金鑰內部記錄。
         *
         * @param keyRef          正規化金鑰路徑
         * @param spec            金鑰規格
         * @param deletionAllowed 是否允許刪除
         * @param imported        是否為 BYOK 匯入金鑰
         * @param allowRotation   是否允許輪換
         */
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

    /**
     * 記憶體內單一金鑰版本之材料與生命週期狀態容器。
     */
    private static final class StoredVersion {

        /**
         * 遞增版本號（從 1 開始）。
         */
        private final int version;

        /**
         * 非對稱金鑰之 X.509 PEM 格式公鑰（對稱／HMAC 金鑰或未推導公鑰之匯入私鑰為 {@code null}）。
         */
        private final String publicKeyPem;

        /**
         * 版本建立時間戳（UTC Epoch 毫秒）。
         */
        private final long createdAtMs;

        /**
         * 私密金鑰材料位元組（對稱／HMAC 為原始密鑰；非對稱為 PKCS#8 DER 私鑰）；清零後為 {@code null}。
         */
        private byte[] material;

        /**
         * 標記此版本材料是否仍存在且可使用（裁剪或清除後設為 {@code false}）。
         */
        private boolean available = true;

        /**
         * 建立單一金鑰版本記錄。
         *
         * @param version      版本號
         * @param material     原始私密金鑰材料位元組
         * @param publicKeyPem 非對稱公鑰 PEM 字串（可為 {@code null}）
         * @param createdAtMs  建立時間戳（毫秒）
         */
        private StoredVersion(int version, byte[] material, String publicKeyPem, long createdAtMs) {
            this.version = version;
            this.material = material;
            this.publicKeyPem = publicKeyPem;
            this.createdAtMs = createdAtMs;
        }

        /**
         * 強制以 {@code 0x00} 覆寫該版本的私密金鑰材料並解除陣列參考，同時將可用旗標設為 {@code false}。
         */
        private void zeroize() {
            if (material != null) {
                Arrays.fill(material, (byte) 0);
                material = null;
            }
            available = false;
        }
    }
}
