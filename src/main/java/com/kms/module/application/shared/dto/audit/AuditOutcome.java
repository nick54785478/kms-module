package com.kms.module.application.shared.dto.audit;

/**
 * KMS 操作稽核事件執行結果列舉（Audit DTO 專屬列舉）。
 */
public enum AuditOutcome {

    /**
     * 操作執行成功。
     */
    SUCCESS,

    /**
     * 操作執行失敗或遭安全攔截。
     */
    FAILURE
}
