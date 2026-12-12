package com.kms.module.presentation.resource.out.audit;

import java.util.List;

/**
 * 稽核事件雜湊鏈清單回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param entries         近期稽核雜湊鏈紀錄清單
 * @param totalReturned   本次回傳筆數
 * @param latestSequence  系統最新稽核序號
 * @param latestEntryHash 系統最新雜湊鏈頂端雜湊
 */
public record AuditTrailListedResource(
        List<AuditChainEntryResource> entries,
        int totalReturned,
        long latestSequence,
        String latestEntryHash
) {
}
