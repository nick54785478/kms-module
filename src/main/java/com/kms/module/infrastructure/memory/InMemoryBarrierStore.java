package com.kms.module.infrastructure.memory;

import com.kms.module.application.shared.dto.barrier.BarrierStatus;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderRekeyedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderStatusGottenResult;
import com.kms.module.application.shared.exception.BarrierAlreadyInitializedException;
import com.kms.module.application.shared.exception.BarrierNotInitializedException;
import com.kms.module.application.shared.exception.BarrierSealedException;
import com.kms.module.application.shared.exception.InvalidUnsealCredentialException;
import com.kms.module.application.shared.security.SecretBytes;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 記憶體內模擬金鑰保險箱儲存庫（供單元測試與零外部依賴本機開發使用）。
 *
 * <p>完整模擬 OpenBao 的保險箱狀態機與雙層根鑰（Unseal Shares -> Root Key）行為：
 * <ul>
 *   <li>初始化後產生隨機 Root Key、指定數量的解封分片與初始 Root Token，並預設進入 {@link BarrierStatus#SEALED}。</li>
 *   <li>解封時檢查分片雜湊；重複提交相同合法分片不會重複計數；提交錯誤分片將立即重置累計進度並拋出例外。</li>
 *   <li>封存（{@link #seal()}）時強制將記憶體內駐留之 Root Key 覆寫為 {@code 0x00} 並清除暫存分片進度。</li>
 *   <li>更換分片（{@link #rekey(int, int)}）時產生全新分片並廢止舊分片，同時保持既有 Root Key 不變。</li>
 * </ul>
 */
public class InMemoryBarrierStore {

    private static final int ROOT_KEY_BYTES = 32;
    private static final int SHARE_BYTES = 32;
    private static final int ROOT_TOKEN_BYTES = 24;

    private final SecureRandom secureRandom = new SecureRandom();

    private BarrierStatus status = BarrierStatus.UNINITIALIZED;
    private int totalShares;
    private int threshold;
    private Set<String> validShareHashes = new HashSet<>();
    private final Set<String> submittedShareHashes = new HashSet<>();

    /**
     * 模擬持久化保存之加密 Root Key（本實作於記憶體以副本模擬，僅供封存後重解封還原）。
     */
    private byte[] persistedRootKey;

    /**
     * 解封後駐留於記憶體之作用中 Root Key；封存時必強制清零。
     */
    private byte[] activeRootKey;

    /**
     * 執行保險箱初始化。
     *
     * @param secretShares    分片總數
     * @param secretThreshold 解封門檻數
     * @return 初始化結果載體（含一次性解封分片與初始 Root Token）
     * @throws BarrierAlreadyInitializedException 若保險箱已初始化
     */
    public synchronized BarrierProviderInitializedResult initialize(int secretShares, int secretThreshold) {
        if (status != BarrierStatus.UNINITIALIZED) {
            throw new BarrierAlreadyInitializedException("In-memory barrier has already been initialized");
        }

        byte[] generatedRootKey = randomBytes(ROOT_KEY_BYTES);
        this.persistedRootKey = Arrays.copyOf(generatedRootKey, generatedRootKey.length);
        Arrays.fill(generatedRootKey, (byte) 0);

        List<SecretBytes> shares = generateShares(secretShares);
        this.validShareHashes = hashAllShares(shares);
        this.totalShares = secretShares;
        this.threshold = secretThreshold;
        this.submittedShareHashes.clear();
        this.status = BarrierStatus.SEALED;

        SecretBytes rootToken = SecretBytes.fromUtf8("s." + encodeBase64Url(randomBytes(ROOT_TOKEN_BYTES)));
        return new BarrierProviderInitializedResult(BarrierStatus.SEALED, shares, rootToken);
    }

    /**
     * 提交單份解封分片嘗試推進解封進度。
     *
     * @param keyShare 解封分片安全容器
     * @return 提交後之最新狀態載體
     * @throws BarrierNotInitializedException   若保險箱尚未初始化
     * @throws InvalidUnsealCredentialException 若分片無效（並自動重置當輪進度）
     */
    public synchronized BarrierProviderStatusGottenResult unseal(SecretBytes keyShare) {
        if (status == BarrierStatus.UNINITIALIZED) {
            throw new BarrierNotInitializedException("Barrier is not initialized");
        }
        if (status == BarrierStatus.UNSEALED) {
            return new BarrierProviderStatusGottenResult(BarrierStatus.UNSEALED, 0, threshold, totalShares);
        }

        String shareHash = sha256Hex(keyShare);
        if (!validShareHashes.contains(shareHash)) {
            submittedShareHashes.clear();
            throw new InvalidUnsealCredentialException("Invalid unseal share provided; unseal progress has been reset");
        }

        submittedShareHashes.add(shareHash);
        if (submittedShareHashes.size() >= threshold) {
            this.activeRootKey = Arrays.copyOf(persistedRootKey, persistedRootKey.length);
            this.submittedShareHashes.clear();
            this.status = BarrierStatus.UNSEALED;
            return new BarrierProviderStatusGottenResult(BarrierStatus.UNSEALED, 0, threshold, totalShares);
        }

        return new BarrierProviderStatusGottenResult(BarrierStatus.SEALED, submittedShareHashes.size(), threshold, totalShares);
    }

    /**
     * 封存鎖定保險箱，立即清零記憶體中作用之 Root Key 與暫存解封進度。
     *
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     */
    public synchronized void seal() {
        if (status == BarrierStatus.UNINITIALIZED) {
            throw new BarrierNotInitializedException("Barrier is not initialized");
        }
        if (activeRootKey != null) {
            Arrays.fill(activeRootKey, (byte) 0);
            activeRootKey = null;
        }
        submittedShareHashes.clear();
        status = BarrierStatus.SEALED;
    }

    /**
     * 於已解封狀態下更換解封分片（舊分片立即失效，既有 Root Key 維持不變）。
     *
     * @param secretShares    新分片總數
     * @param secretThreshold 新門檻數
     * @return 新分片結果載體
     * @throws BarrierNotInitializedException 若保險箱尚未初始化
     * @throws BarrierSealedException         若保險箱處於封存狀態
     */
    public synchronized BarrierProviderRekeyedResult rekey(int secretShares, int secretThreshold) {
        if (status == BarrierStatus.UNINITIALIZED) {
            throw new BarrierNotInitializedException("Barrier is not initialized");
        }
        if (status != BarrierStatus.UNSEALED) {
            throw new BarrierSealedException("Barrier must be unsealed before performing rekey");
        }

        List<SecretBytes> newShares = generateShares(secretShares);
        this.validShareHashes = hashAllShares(newShares);
        this.totalShares = secretShares;
        this.threshold = secretThreshold;
        this.submittedShareHashes.clear();

        return new BarrierProviderRekeyedResult(BarrierStatus.UNSEALED, newShares, threshold, totalShares);
    }

    /**
     * 取得目前保險箱狀態與進度。
     *
     * @return 狀態載體
     */
    public synchronized BarrierProviderStatusGottenResult getStatus() {
        int progress = (status == BarrierStatus.SEALED) ? submittedShareHashes.size() : 0;
        return new BarrierProviderStatusGottenResult(status, progress, threshold, totalShares);
    }

    /**
     * 供單元測試與同行程模擬引擎驗證 Root Key 雜湊指紋（Rekey 前後應完全一致，封存時為空）。
     *
     * @return 若已解封回傳作用中 Root Key 的 SHA-256 指紋，否則回傳 {@code null}
     */
    public synchronized String activeRootKeyFingerprint() {
        if (status != BarrierStatus.UNSEALED || activeRootKey == null) {
            return null;
        }
        return sha256Hex(activeRootKey);
    }

    private List<SecretBytes> generateShares(int count) {
        List<SecretBytes> shares = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            String shareText = encodeBase64Url(randomBytes(SHARE_BYTES));
            shares.add(SecretBytes.fromUtf8(shareText));
        }
        return shares;
    }

    private Set<String> hashAllShares(List<SecretBytes> shares) {
        Set<String> hashes = new HashSet<>(shares.size());
        for (SecretBytes share : shares) {
            hashes.add(sha256Hex(share));
        }
        return hashes;
    }

    private byte[] randomBytes(int length) {
        byte[] buffer = new byte[length];
        secureRandom.nextBytes(buffer);
        return buffer;
    }

    private String encodeBase64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String sha256Hex(SecretBytes secret) {
        return secret.expose(this::sha256Hex);
    }

    private String sha256Hex(byte[] input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input);
            StringBuilder hex = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm unavailable in JVM", ex);
        }
    }
}
