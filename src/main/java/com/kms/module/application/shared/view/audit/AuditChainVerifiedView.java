package com.kms.module.application.shared.view.audit;

/**
 * 稽核雜湊鏈完整性驗證投影視圖（CQRS Query View Projection，純資料載體）。
 *
 * @param valid               整條雜湊鏈是否 100% 完整無竄改
 * @param verifiedCount       成功通過驗證之紀錄總筆數
 * @param firstBrokenSequence 若發現竄改或斷鏈，回報第一筆異常序號（完整無誤時為 {@code null}）
 * @param failureReason       失敗原因說明（完整無誤時為 {@code null}）
 * @param headHash            驗證完成後之最新頂端雜湊值
 */
public record AuditChainVerifiedView(
        boolean valid,
        long verifiedCount,
        Long firstBrokenSequence,
        String failureReason,
        String headHash
) {
}
