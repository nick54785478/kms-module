package com.kms.module.application.port.in.audit;

import com.kms.module.application.shared.command.audit.RecordAuditEventCommand;

/**
 * 記錄 KMS 操作安全稽核事件之 Inbound Port（UseCase）。
 *
 * <p>統一承接模組 01～07 之脫敏稽核請求，協調 SHA-256 防竄改雜湊鏈同步落盤、
 * {@code Fail-Closed} 安全保護與事件驅動（EDA）下游發布。
 */
@FunctionalInterface
public interface RecordAuditEventUseCase {

    /**
     * 記錄單筆脫敏 KMS 操作稽核事件，並於上鏈成功後發布 {@code AuditEventRecordedEvent}。
     *
     * @param command 稽核記錄命令（僅含白名單脫敏中繼資料）
     */
    void record(RecordAuditEventCommand command);
}
