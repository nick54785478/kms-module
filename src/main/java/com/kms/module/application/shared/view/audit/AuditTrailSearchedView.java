package com.kms.module.application.shared.view.audit;

import com.kms.module.application.shared.dto.audit.AuditChainEntryRecord;
import java.util.List;

/**
 * 稽核事件雜湊鏈查詢投影視圖（CQRS Query View Projection，純資料載體）。
 *
 * @param entries         符合過濾條件之稽核雜湊鏈紀錄清單（依序號由新到舊或由舊到新排序）
 * @param totalReturned   本次回傳筆數
 * @param latestSequence  目前系統最新稽核序號（若尚無紀錄為 {@code 0}）
 * @param latestEntryHash 目前系統最新雜湊鏈頂端雜湊（若尚無紀錄為創世 64 個 0）
 */
public record AuditTrailSearchedView(
        List<AuditChainEntryRecord> entries,
        int totalReturned,
        long latestSequence,
        String latestEntryHash
) {
}
