package com.kms.module.application.shared.dto.audit;

/**
 * KMS 操作稽核事件分類（雙軌稽核模型，Audit DTO 專屬列舉）。
 */
public enum AuditCategory {

    /**
     * 管理活動（如保險箱初始化、解封、封存、更換分片、建鑰、輪換、停用、清除）。
     */
    ADMIN_ACTIVITY,

    /**
     * 資料存取活動（如加解密、產生 DEK、信封加解密、簽章與驗章）。
     */
    DATA_ACCESS
}
