package com.kms.module.application.shared.command.audit;

import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.exception.KmsErrorCode;
import java.util.Objects;

/**
 * 記錄 KMS 操作安全稽核事件命令（純 Java Command，遵循 {@code V + N + Command} 命名規範）。
 *
 * <p>由模組 01～07 各應用服務於操作成功或失敗時建構並交由 {@code RecordAuditEventUseCase}
 * 統一產生事件 ID、計算耗時、寫入防竄改雜湊鏈並發布 {@code AuditEventRecordedEvent}。
 * 僅允許傳入白名單脫敏中繼資料，嚴禁夾帶任何明文、密文、DEK 或私鑰。
 *
 * @param category   雙軌稽核分類（{@code ADMIN_ACTIVITY} 或 {@code DATA_ACCESS}）
 * @param operation  操作代號（如 {@code barrier.unseal}、{@code envelope.seal}）
 * @param keyRef     選填之正規化邏輯金鑰路徑（非金鑰操作可為 {@code null}）
 * @param keyVersion 選填之實際使用金鑰版本號（失敗或無版本操作可為 {@code null}）
 * @param providerId 執行操作之底層加密引擎代號
 * @param cacheHit   是否命中本地 DEK 或公鑰快取
 * @param outcome    執行結果（{@code SUCCESS} 或 {@code FAILURE}）
 * @param errorCode  失敗時之 KMS 錯誤碼（成功時為 {@code null}）
 * @param startMs    操作起始時間戳（UTC Epoch 毫秒，用於計算耗時）
 */
public record RecordAuditEventCommand(
        AuditCategory category,
        String operation,
        String keyRef,
        Integer keyVersion,
        String providerId,
        boolean cacheHit,
        AuditOutcome outcome,
        KmsErrorCode errorCode,
        long startMs
) {

    /**
     * 建構期驗證核心必填稽核欄位。
     */
    public RecordAuditEventCommand {
        Objects.requireNonNull(category, "category must not be null");
        if (operation == null || operation.isBlank()) {
            throw new IllegalArgumentException("operation must not be null or blank");
        }
        Objects.requireNonNull(outcome, "outcome must not be null");
    }
}
