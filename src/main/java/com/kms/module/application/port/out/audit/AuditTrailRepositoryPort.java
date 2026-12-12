package com.kms.module.application.port.out.audit;

import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditChainEntryRecord;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.application.shared.dto.audit.AuditMetricsSnapshot;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.view.audit.AuditChainVerifiedView;
import java.util.List;

/**
 * 防竄改雜湊鏈稽核儲存庫與完整性驗證介面（Application Outbound Port，遵循 {@code N + Repository + Port} 命名規範）。
 */
public interface AuditTrailRepositoryPort {

    /**
     * 以執行緒安全原子方式將稽核事件串接入 SHA-256 雜湊鏈並持久化（含選配 JSONL 檔案或資料庫）。
     *
     * @param event 白名單脫敏稽核事件
     * @return 串接完成後之 {@link AuditChainEntryRecord}
     */
    AuditChainEntryRecord append(AuditEventRecord event);

    /**
     * 依複合條件查詢近期稽核雜湊鏈紀錄（依序號由新到舊回傳，最多 {@code limit} 筆）。
     *
     * @param category  選填雙軌分類過濾
     * @param operation 選填操作名稱過濾
     * @param keyRef    選填邏輯金鑰路徑過濾
     * @param outcome   選填結果過濾
     * @param cacheHit  選填本地快取命中過濾
     * @param limit     回傳筆數上限
     * @return 符合條件之稽核雜湊鏈紀錄清單
     */
    List<AuditChainEntryRecord> search(
            AuditCategory category,
            String operation,
            String keyRef,
            AuditOutcome outcome,
            Boolean cacheHit,
            int limit
    );

    /**
     * 取得目前系統最新稽核序號（尚無任何紀錄時為 {@code 0}）。
     *
     * @return 最新序號
     */
    long latestSequence();

    /**
     * 取得目前系統最新雜湊鏈頂端雜湊（尚無任何紀錄時為創世 64 個 0）。
     *
     * @return 最新頂端雜湊
     */
    String latestEntryHash();

    /**
     * 從創世紀錄起逐筆重新計算 SHA-256 驗證整條稽核雜湊鏈完整性（偵測竄改、刪行或斷鏈）。
     *
     * @return {@link AuditChainVerifiedView} 驗證結果
     */
    AuditChainVerifiedView verifyChain();

    /**
     * 取得目前營運觀測指標快照（總操作數、成功率、本地快取命中率、操作與錯誤碼分佈）。
     *
     * @return {@link AuditMetricsSnapshot}
     */
    AuditMetricsSnapshot getMetricsSnapshot();
}
