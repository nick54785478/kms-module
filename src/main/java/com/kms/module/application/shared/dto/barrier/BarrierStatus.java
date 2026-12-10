package com.kms.module.application.shared.dto.barrier;

/**
 * 金鑰保險箱（Barrier）運行狀態列舉（Barrier DTO 專屬配套狀態）。
 *
 * <p>對應 OpenBao Sys 生命週期狀態，用於表達保險箱是否允許執行敏感密碼學運算與金鑰存取。
 */
public enum BarrierStatus {

    /**
     * 保險箱尚未初始化（首次部署，尚無 Root Key 與解封設定）。
     */
    UNINITIALIZED,

    /**
     * 保險箱處於封存鎖定狀態，拒絕所有加解密與金鑰材料操作。
     */
    SEALED,

    /**
     * 保險箱已解封，允許執行加解密、金鑰輪換與 Rekey 操作。
     */
    UNSEALED
}
