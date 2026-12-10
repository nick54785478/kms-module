package com.kms.module.infrastructure.persistence.key.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

/**
 * 金鑰非機密目錄持久化實體（Persistence Entity，對應資料表 {@code kms_key_catalog}）。
 *
 * <p>嚴格僅儲存金鑰中繼資料、保護等級、引擎路由識別與版本摘要；
 * <strong>絕不儲存</strong>任何對稱金鑰明文、私鑰明文、DEK 或解封分片。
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

    @Id
    @Column(name = "key_ref", length = 512, nullable = false)
    private String keyRef;

    @Column(name = "purpose", length = 32, nullable = false)
    private String purpose;

    @Column(name = "algorithm", length = 64, nullable = false)
    private String algorithm;

    @Column(name = "protection_level", length = 32, nullable = false)
    private String protectionLevel;

    @Column(name = "provider_id", length = 64, nullable = false)
    private String providerId;

    @Column(name = "latest_version", nullable = false)
    private int latestVersion;

    @Column(name = "min_decryption_version", nullable = false)
    private int minDecryptionVersion;

    @Column(name = "min_encryption_version", nullable = false)
    private int minEncryptionVersion;

    @Column(name = "min_available_version", nullable = false)
    private int minAvailableVersion;

    @Column(name = "deletion_allowed", nullable = false)
    private boolean deletionAllowed;

    @Column(name = "imported", nullable = false)
    private boolean imported;

    @Column(name = "created_at_ms", nullable = false)
    private long createdAtMs;

    @Column(name = "updated_at_ms", nullable = false)
    private long updatedAtMs;

    /**
     * JPA 規範所需之預設建構子。
     */
    protected KeyCatalogEntity() {
    }

    /**
     * 建立完整欄位之金鑰目錄持久化實體。
     *
     * @param keyRef               正規化邏輯金鑰路徑
     * @param purpose              金鑰用途名稱
     * @param algorithm            演算法名稱
     * @param protectionLevel      保護等級名稱
     * @param providerId           引擎識別
     * @param latestVersion        最新版本號
     * @param minDecryptionVersion 最低解密版本號
     * @param minEncryptionVersion 最低加密版本號
     * @param minAvailableVersion  最低保留版本號
     * @param deletionAllowed      是否允許刪除
     * @param imported             是否為 BYOK 匯入
     * @param createdAtMs          建立時間毫秒
     * @param updatedAtMs          更新時間毫秒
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
     * 取得正規化邏輯金鑰路徑。
     *
     * @return 金鑰路徑主鍵
     */
    public String getKeyRef() {
        return keyRef;
    }

    /**
     * 取得金鑰用途名稱。
     *
     * @return 用途名稱
     */
    public String getPurpose() {
        return purpose;
    }

    /**
     * 取得金鑰演算法名稱。
     *
     * @return 演算法名稱
     */
    public String getAlgorithm() {
        return algorithm;
    }

    /**
     * 取得保護等級名稱。
     *
     * @return 保護等級名稱
     */
    public String getProtectionLevel() {
        return protectionLevel;
    }

    /**
     * 取得所屬後端引擎識別。
     *
     * @return 引擎識別
     */
    public String getProviderId() {
        return providerId;
    }

    /**
     * 取得目前最新版本號。
     *
     * @return 最新版本號
     */
    public int getLatestVersion() {
        return latestVersion;
    }

    /**
     * 取得最低允許解密版本號。
     *
     * @return 最低解密版本號
     */
    public int getMinDecryptionVersion() {
        return minDecryptionVersion;
    }

    /**
     * 取得最低允許加密版本號。
     *
     * @return 最低加密版本號
     */
    public int getMinEncryptionVersion() {
        return minEncryptionVersion;
    }

    /**
     * 取得最低保留可用版本號。
     *
     * @return 最低保留版本號
     */
    public int getMinAvailableVersion() {
        return minAvailableVersion;
    }

    /**
     * 取得是否允許刪除旗標。
     *
     * @return 是否允許刪除
     */
    public boolean isDeletionAllowed() {
        return deletionAllowed;
    }

    /**
     * 取得是否為 BYOK 匯入旗標。
     *
     * @return 是否為 BYOK 匯入
     */
    public boolean isImported() {
        return imported;
    }

    /**
     * 取得建立時間（UTC Epoch 毫秒）。
     *
     * @return 建立時間毫秒
     */
    public long getCreatedAtMs() {
        return createdAtMs;
    }

    /**
     * 取得最後更新時間（UTC Epoch 毫秒）。
     *
     * @return 更新時間毫秒
     */
    public long getUpdatedAtMs() {
        return updatedAtMs;
    }

    /**
     * 以最新之底層引擎狀態同步更新可變中繼資料欄位（保留原 {@code createdAtMs}）。
     *
     * @param latestVersion        最新版本號
     * @param minDecryptionVersion 最低解密版本號
     * @param minEncryptionVersion 最低加密版本號
     * @param minAvailableVersion  最低保留版本號
     * @param deletionAllowed      是否允許刪除
     * @param updatedAtMs          最後更新時間毫秒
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
