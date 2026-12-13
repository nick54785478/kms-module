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
 * <p>
 * 完整模擬 OpenBao 的保險箱狀態機與雙層根鑰（Unseal Shares -> Root Key）行為：
 * <ul>
 * <li>初始化後產生隨機 Root Key、指定數量的解封分片與初始 Root Token，並預設進入
 * {@link BarrierStatus#SEALED}。</li>
 * <li>解封時檢查分片雜湊；重複提交相同合法分片不會重複計數；提交錯誤分片將立即重置累計進度並拋出例外。</li>
 * <li>封存（{@link #seal()}）時強制將記憶體內駐留之 Root Key 覆寫為 {@code 0x00} 並清除暫存分片進度。</li>
 * <li>更換分片（{@link #rekey(int, int)}）時產生全新分片並廢止舊分片，同時保持既有 Root Key 不變。</li>
 * </ul>
 */
public class InMemoryBarrierStore {

    /**
     * 模擬根鑰（Root Key）長度：32 bytes（256-bit）。
     */
    private static final int ROOT_KEY_BYTES = 32;

    /**
     * 單份解封分片（Unseal Share）的原始亂數長度：32 bytes（256-bit）。
     */
    private static final int SHARE_BYTES = 32;

    /**
     * 初始 Root Token 隨機負載長度：24 bytes（192-bit），編碼後加上 {@code s.} 前綴模擬 OpenBao 權杖格式。
     */
    private static final int ROOT_TOKEN_BYTES = 24;

    /**
     * 密碼學安全隨機數產生器（CSPRNG），用於產生 Root Key、解封分片與初始 Root Token。
     */
    private final SecureRandom secureRandom = new SecureRandom();

    /**
     * 保險箱目前所處之狀態機階段，初始為 {@link BarrierStatus#UNINITIALIZED}。
     */
    private BarrierStatus status = BarrierStatus.UNINITIALIZED;

    /**
     * 本輪設定之解封分片總數（N）。
     */
    private int totalShares;

    /**
     * 解封保險箱所需提交之不同合法分片最低門檻數（K，滿足 1 <= K <= N）。
     */
    private int threshold;

    /**
     * 合法解封分片的 SHA-256 十六進位雜湊集合；僅保存雜湊而不留存分片明文以降低敏感資料暴露風險。
     */
    private Set<String> validShareHashes = new HashSet<>();

    /**
     * 當前解封輪次已驗證通過之不重複分片雜湊集合；成功解封、封存或遇偽造分片時皆會清空。
     */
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

        // 產生 256-bit 隨機 Root Key，複製至持久化模擬欄位後立即覆寫暫存陣列
        byte[] generatedRootKey = randomBytes(ROOT_KEY_BYTES);
        this.persistedRootKey = Arrays.copyOf(generatedRootKey, generatedRootKey.length);
        Arrays.fill(generatedRootKey, (byte) 0);

        // 產生解封分片並僅記錄其 SHA-256 雜湊；初始化完成後預設保持 SEALED 狀態等待解封
        List<SecretBytes> shares = generateShares(secretShares);
        this.validShareHashes = hashAllShares(shares);
        this.totalShares = secretShares;
        this.threshold = secretThreshold;
        this.submittedShareHashes.clear();
        this.status = BarrierStatus.SEALED;

        // 核發一次性初始 Root Token（以 "s." 前綴模擬 OpenBao Service Token 樣式）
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
        // 已處於解封狀態時採冪等處理，直接回傳目前 UNSEALED 狀態而不重複驗證
        if (status == BarrierStatus.UNSEALED) {
            return new BarrierProviderStatusGottenResult(BarrierStatus.UNSEALED, 0, threshold, totalShares);
        }

        // 以 SHA-256 比對分片有效性；若提交偽造分片則立即清空當輪累計進度以防暴力試探
        String shareHash = sha256Hex(keyShare);
        if (!validShareHashes.contains(shareHash)) {
            submittedShareHashes.clear();
            throw new InvalidUnsealCredentialException("Invalid unseal share provided; unseal progress has been reset");
        }

        // Set 語意保證重複提交同一合法分片具冪等性（不會重複累計 progress）
        submittedShareHashes.add(shareHash);
        if (submittedShareHashes.size() >= threshold) {
            // 達到門檻（K）後將 Root Key 載入作用中記憶體，並清空當輪暫存分片進度
            this.activeRootKey = Arrays.copyOf(persistedRootKey, persistedRootKey.length);
            this.submittedShareHashes.clear();
            this.status = BarrierStatus.UNSEALED;
            return new BarrierProviderStatusGottenResult(BarrierStatus.UNSEALED, 0, threshold, totalShares);
        }

        return new BarrierProviderStatusGottenResult(BarrierStatus.SEALED, submittedShareHashes.size(), threshold,
                totalShares);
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
        // 強制以 0x00 覆寫記憶體中的作用中 Root Key 並解除參考（Zeroize）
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

        // 僅替換解封分片集合與門檻設定，persistedRootKey 與 activeRootKey 皆維持原值不變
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

    /**
     * 產生指定數量的隨機解封分片，各分片以 Base64URL（無填補）編碼後封裝為 {@link SecretBytes}。
     *
     * @param count 欲產生的分片數量
     * @return 新建立之解封分片清單
     */
    private List<SecretBytes> generateShares(int count) {
        List<SecretBytes> shares = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            String shareText = encodeBase64Url(randomBytes(SHARE_BYTES));
            shares.add(SecretBytes.fromUtf8(shareText));
        }
        return shares;
    }

    /**
     * 計算整批解封分片的 SHA-256 十六進位雜湊集合，供後續解封驗證比對使用。
     *
     * @param shares 解封分片清單
     * @return 對應之 SHA-256 雜湊集合
     */
    private Set<String> hashAllShares(List<SecretBytes> shares) {
        Set<String> hashes = new HashSet<>(shares.size());
        for (SecretBytes share : shares) {
            hashes.add(sha256Hex(share));
        }
        return hashes;
    }

    /**
     * 使用 {@link SecureRandom} 產生指定長度的密碼學安全隨機位元組陣列。
     *
     * @param length 欲產生的位元組長度
     * @return 隨機位元組陣列
     */
    private byte[] randomBytes(int length) {
        byte[] buffer = new byte[length];
        secureRandom.nextBytes(buffer);
        return buffer;
    }

    /**
     * 將位元組陣列編碼為無填補（unpadded）之 Base64URL 字串。
     *
     * @param bytes 原始位元組陣列
     * @return Base64URL 編碼字串
     */
    private String encodeBase64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /**
     * 透過 {@link SecretBytes#expose} 計算敏感位元組之 SHA-256 十六進位雜湊，
     * 避免在呼叫端額外複製敏感陣列。
     *
     * @param secret 敏感位元組容器
     * @return 小寫十六進位 SHA-256 雜湊字串
     */
    private String sha256Hex(SecretBytes secret) {
        return secret.expose(this::sha256Hex);
    }

    /**
     * 計算輸入位元組陣列之 SHA-256 雜湊並轉為 64 字元小寫十六進位字串。
     *
     * @param input 原始位元組陣列
     * @return 小寫十六進位 SHA-256 雜湊字串
     * @throws IllegalStateException 若執行期 JVM 缺少標準 SHA-256 實作
     */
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
