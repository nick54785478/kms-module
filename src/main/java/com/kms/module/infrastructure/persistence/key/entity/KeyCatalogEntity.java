package com.kms.module.infrastructure.persistence.key.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

/**
 * 金鑰非機密目錄持久化實體（Persistence Entity，對應資料表 {@code kms_key_catalog}）。
 *
 * <p>遵循 {@code N + Entity} 命名規範，供模組 02 金鑰生命週期變更時同步寫入可查詢之中繼資料索引：
 * <ul>
 *   <li>嚴格僅儲存金鑰規格、保護等級、後端引擎識別與版本策略摘要。</li>
 *   <li><strong>絕不儲存</strong>任何對稱金鑰明文、非對稱私鑰、DEK 或保險箱解封分片。</li>
 *   <li>於 {@code provider_id} 與 {@code purpose} 建立索引，支援依後端或用途快速盤點。</li>
 * </ul>
 */
@Entity
@Table(
        name = "kms_key_catalog",
        indexes = {
                @Index(name = "idx_kms_key_catalog_provider", columnList = "provider_id"),
                @Index(name = "idx_kms_key_catalog_purpose", columnList = "purpose")
        }
)
public class KeyCatalogEntity {

    /**
     * 主鍵：正規化邏輯金鑰路徑（對應欄位 {@code key_ref}，最大長度 512，例如 {@code keys/orders-payment-kek}）。
     */
    @Id
    @Column(name = "key_ref", length = 512, nullable = false)
    private String keyRef;

    /**
     * 金鑰單一用途名稱（對應欄位 {@code purpose}，合法值：{@code ENCRYPT_DECRYPT}、{@code ASYMMETRIC_SIGN}、{@code ASYMMETRIC_DECRYPT}、{@code MAC}）。
     */
    @Column(name = "purpose", length = 32, nullable = false)
    private String purpose;

    /**
     * 金鑰加密演算法名稱（對應欄位 {@code algorithm}，例如 {@code AES_256_GCM}、{@code ED25519}、{@code HMAC_SHA256}）。
     */
    @Column(name = "algorithm", length = 64, nullable = false)
    private String algorithm;

    /**
     * 金鑰保護等級（對應欄位 {@code protection_level}，合法值：{@code SOFTWARE}、{@code HSM}、{@code EXTERNAL}）。
     */
    @Column(name = "protection_level", length = 32, nullable = false)
    private String protectionLevel;

    /**
     * 所屬底層密碼學引擎識別代號（對應欄位 {@code provider_id}，例如 {@code openbao}、{@code in-memory}）。
     */
    @Column(name = "provider_id", length = 64, nullable = false)
    private String providerId;

    /**
     * 目前最新金鑰版本號（對應欄位 {@code latest_version}，自 {@code 1} 起隨輪換或 BYOK 匯入單調遞增）。
     */
    @Column(name = "latest_version", nullable = false)
    private int latestVersion;

    /**
     * 最低允許用於解密／簽驗／MAC 運算之版本門檻（對應欄位 {@code min_decryption_version}，低於此門檻之舊版將遭軟停用）。
     */
    @Column(name = "min_decryption_version", nullable = false)
    private int minDecryptionVersion;

    /**
     * 最低允許用於加密之版本門檻（對應欄位 {@code min_encryption_version}，{@code 0} 代表未設限）。
     */
    @Column(name = "min_encryption_version", nullable = false)
    private int minEncryptionVersion;

    /**
     * 最低實體保留版本號（對應欄位 {@code min_available_version}，低於此版本之舊金鑰材料皆已裁剪清零）。
     */
    @Column(name = "min_available_version", nullable = false)
    private int minAvailableVersion;

    /**
     * 刪除保護開關（對應欄位 {@code deletion_allowed}；預設 {@code false}，須設為 {@code true} 方可執行不可逆清除）。
     */
    @Column(name = "deletion_allowed", nullable = false)
    private boolean deletionAllowed;

    /**
     * 是否為外部匯入之企業自有金鑰 BYOK（對應欄位 {@code imported}；{@code true} 代表 BYOK，{@code false} 代表由 KMS 原生鑄造）。
     */
    @Column(name = "imported", nullable = false)
    private boolean imported;

    /**
     * 目錄紀錄首次建立時間戳（UTC Epoch 毫秒，對應欄位 {@code created_at_ms}，後續更新時保留原值不覆寫）。
     */
    @Column(name = "created_at_ms", nullable = false)
    private long createdAtMs;

    /**
     * 目錄紀錄最後一次中繼資料同步更新時間戳（UTC Epoch 毫秒，對應欄位 {@code updated_at_ms}）。
     */
    @Column(name = "updated_at_ms", nullable = false)
    private long updatedAtMs;

    /**
     * JPA / Hibernate 規範所需之受保護無參數建構子（僅供 ORM 反射實例化使用）。
     */
    protected KeyCatalogEntity() {
    }

    /**
     * 建立完整欄位之金鑰非機密目錄持久化實體。
     *
     * @param keyRef               正規化邏輯金鑰路徑（主鍵，例如 {@code keys/orders-payment-kek}）
     * @param purpose              金鑰用途名稱（如 {@code ENCRYPT_DECRYPT}、{@code ASYMMETRIC_SIGN}）
     * @param algorithm            演算法名稱（如 {@code AES_256_GCM}、{@code ED25519}）
     * @param protectionLevel      保護等級名稱（{@code SOFTWARE} / {@code HSM} / {@code EXTERNAL}）
     * @param providerId           所屬底層密碼學引擎識別代號（如 {@code openbao}）
     * @param latestVersion        目前最新版本號
     * @param minDecryptionVersion 最低允許解密／驗章版本號
     * @param minEncryptionVersion 最低允許加密版本號（{@code 0} 表示未設限）
     * @param minAvailableVersion  最低實體保留版本號（低於此門檻皆已裁剪）
     * @param deletionAllowed      是否允許不可逆刪除
     * @param imported             是否為外部 BYOK 匯入金鑰
     * @param createdAtMs          目錄建立時間戳（UTC Epoch 毫秒）
     * @param updatedAtMs          最後同步更新時間戳（UTC Epoch 毫秒）
     */
    public KeyCatalogEntity(
            String keyRef,
            String purpose,
            String algorithm,
            String protectionLevel,
            String providerId,
            int latestVersion,
            int minDecryptionVersion,
            int minEncryptionVersion,
            int minAvailableVersion,
            boolean deletionAllowed,
            boolean imported,
            long createdAtMs,
            long updatedAtMs
    ) {
        this.keyRef = keyRef;
        this.purpose = purpose;
        this.algorithm = algorithm;
        this.protectionLevel = protectionLevel;
        this.providerId = providerId;
        this.latestVersion = latestVersion;
        this.minDecryptionVersion = minDecryptionVersion;
        this.minEncryptionVersion = minEncryptionVersion;
        this.minAvailableVersion = minAvailableVersion;
        this.deletionAllowed = deletionAllowed;
        this.imported = imported;
        this.createdAtMs = createdAtMs;
        this.updatedAtMs = updatedAtMs;
    }

    /**
     * 取得正規化邏輯金鑰路徑（主鍵）。
     *
     * @return 正規化邏輯金鑰路徑
     */
    public String getKeyRef() {
        return keyRef;
    }

    /**
     * 取得金鑰單一用途名稱。
     *
     * @return 金鑰用途名稱
     */
    public String getPurpose() {
        return purpose;
    }

    /**
     * 取得金鑰加密演算法名稱。
     *
     * @return 金鑰演算法名稱
     */
    public String getAlgorithm() {
        return algorithm;
    }

    /**
     * 取得金鑰保護等級名稱。
     *
     * @return 保護等級名稱（{@code SOFTWARE} / {@code HSM} / {@code EXTERNAL}）
     */
    public String getProtectionLevel() {
        return protectionLevel;
    }

    /**
     * 取得所屬底層密碼學引擎識別代號。
     *
     * @return 底層引擎識別代號
     */
    public String getProviderId() {
        return providerId;
    }

    /**
     * 取得目前最新金鑰版本號。
     *
     * @return 最新金鑰版本號
     */
    public int getLatestVersion() {
        return latestVersion;
    }

    /**
     * 取得最低允許解密／簽驗版本門檻。
     *
     * @return 最低解密版本號
     */
    public int getMinDecryptionVersion() {
        return minDecryptionVersion;
    }

    /**
     * 取得最低允許加密版本門檻。
     *
     * @return 最低加密版本號（{@code 0} 代表未設限）
     */
    public int getMinEncryptionVersion() {
        return minEncryptionVersion;
    }

    /**
     * 取得最低實體保留可用版本號。
     *
     * @return 最低實體保留版本號
     */
    public int getMinAvailableVersion() {
        return minAvailableVersion;
    }

    /**
     * 取得是否允許不可逆刪除之保護開關狀態。
     *
     * @return 若已解鎖允許刪除回傳 {@code true}，否則回傳 {@code false}
     */
    public boolean isDeletionAllowed() {
        return deletionAllowed;
    }

    /**
     * 取得此金鑰是否為外部 BYOK 匯入。
     *
     * @return 若為 BYOK 匯入金鑰回傳 {@code true}，原生鑄造回傳 {@code false}
     */
    public boolean isImported() {
        return imported;
    }

    /**
     * 取得目錄紀錄首次建立時間戳（UTC Epoch 毫秒）。
     *
     * @return 建立時間毫秒值
     */
    public long getCreatedAtMs() {
        return createdAtMs;
    }

    /**
     * 取得目錄紀錄最後更新時間戳（UTC Epoch 毫秒）。
     *
     * @return 最後更新時間毫秒值
     */
    public long getUpdatedAtMs() {
        return updatedAtMs;
    }

    /**
     * 以最新之底層引擎狀態同步更新可變中繼資料欄位（固定保留不可變之規格欄位與原始 {@code createdAtMs}）。
     *
     * @param latestVersion        最新金鑰版本號
     * @param minDecryptionVersion 最低允許解密／驗章版本號
     * @param minEncryptionVersion 最低允許加密版本號
     * @param minAvailableVersion  最低實體保留版本號
     * @param deletionAllowed      是否允許不可逆刪除
     * @param updatedAtMs          最後同步更新時間戳（UTC Epoch 毫秒）
     */
    public void syncMutableMetadata(
            int latestVersion,
            int minDecryptionVersion,
            int minEncryptionVersion,
            int minAvailableVersion,
            boolean deletionAllowed,
            long updatedAtMs
    ) {
        this.latestVersion = latestVersion;
        this.minDecryptionVersion = minDecryptionVersion;
        this.minEncryptionVersion = minEncryptionVersion;
        this.minAvailableVersion = minAvailableVersion;
        this.deletionAllowed = deletionAllowed;
        this.updatedAtMs = updatedAtMs;
    }
}
