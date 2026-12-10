package com.kms.module.infrastructure.persistence.key.repository;

import com.kms.module.infrastructure.persistence.key.entity.KeyCatalogEntity;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

/**
 * 金鑰非機密目錄 Spring Data JPA 儲存庫介面。
 */
public interface KeyCatalogJpaRepository extends JpaRepository<KeyCatalogEntity, String> {

    /**
     * 依邏輯金鑰路徑前綴升冪查詢目錄紀錄。
     *
     * @param prefix 路徑前綴
     * @return 符合條件之實體清單
     */
    List<KeyCatalogEntity> findByKeyRefStartingWithOrderByKeyRefAsc(String prefix);

    /**
     * 依金鑰用途升冪查詢目錄紀錄。
     *
     * @param purpose 金鑰用途名稱
     * @return 符合條件之實體清單
     */
    List<KeyCatalogEntity> findByPurposeOrderByKeyRefAsc(String purpose);

    /**
     * 依邏輯金鑰路徑升冪查詢全部目錄紀錄。
     *
     * @return 全部目錄實體清單
     */
    List<KeyCatalogEntity> findAllByOrderByKeyRefAsc();
}
