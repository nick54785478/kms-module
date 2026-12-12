package com.kms.module.presentation.resource.out.audit;

/**
 * 稽核雜湊鏈完整性驗證回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param valid               雜湊鏈是否 100% 完整無竄改
 * @param verifiedCount       成功通過驗證之紀錄筆數
 * @param firstBrokenSequence 若發現異常，第一筆異常序號（完整無誤時為 {@code null}）
 * @param failureReason       失敗原因說明（完整無誤時為 {@code null}）
 * @param headHash            驗證完成後之頂端雜湊值
 */
public record AuditChainVerifiedResource(
        boolean valid,
        long verifiedCount,
        Long firstBrokenSequence,
        String failureReason,
        String headHash
) {
}
