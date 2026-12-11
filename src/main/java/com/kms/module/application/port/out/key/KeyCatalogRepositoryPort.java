package com.kms.module.application.port.out.key;

import com.kms.module.application.shared.dto.provider.KeyCatalogRecord;
import com.kms.module.application.shared.security.KeyPurpose;
import java.util.List;
import java.util.Optional;

/**
 * 金鑰非機密目錄持久化儲存庫之 Outbound Port（遵循 {@code N + Repository + Port} 命名規範）。
 *
 * <p>本 Port 為選配擴充契約：未啟用 JPA 時由 {@code NoopKeyCatalogRepositoryAdapter} 提供零依賴實作；
 * 啟用 JPA 時由 {@code JpaKeyCatalogRepositoryAdapter} 落地至 {@code kms_key_catalog} 資料表。
 */
public interface KeyCatalogRepositoryPort {

    /**
     * 新增或更新單筆金鑰目錄中繼資料。
     *
     * @param record 非機密金鑰目錄載體
     */
    void upsert(KeyCatalogRecord record);

    /**
     * 依邏輯金鑰路徑查詢目錄紀錄。
     *
     * @param keyRef 正規化邏輯金鑰路徑
     * @return 若存在回傳目錄紀錄
     */
    Optional<KeyCatalogRecord> findByKeyRef(String keyRef);

    /**
     * 依路徑前綴查詢符合條件之金鑰目錄紀錄。
     *
     * @param prefixFilter 路徑前綴（可為 {@code null} 代表全查）
     * @return 目錄紀錄清單
     */
    List<KeyCatalogRecord> findByPrefix(String prefixFilter);

    /**
     * 依用途查詢金鑰目錄紀錄。
     *
     * @param purpose 金鑰用途
     * @return 目錄紀錄清單
     */
    List<KeyCatalogRecord> findByPurpose(KeyPurpose purpose);

    /**
     * 依邏輯金鑰路徑刪除目錄紀錄（於不可逆清除金鑰後呼叫）。
     *
     * @param keyRef 正規化邏輯金鑰路徑
     */
    void deleteByKeyRef(String keyRef);
}
