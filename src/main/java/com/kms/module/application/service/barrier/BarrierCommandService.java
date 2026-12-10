package com.kms.module.application.service.barrier;

import com.kms.module.application.assembler.BarrierResultAssembler;
import com.kms.module.application.shared.command.barrier.InitializeBarrierCommand;
import com.kms.module.application.shared.command.barrier.RekeyBarrierCommand;
import com.kms.module.application.shared.command.barrier.SealBarrierCommand;
import com.kms.module.application.shared.command.barrier.UnsealBarrierCommand;
import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.dto.barrier.BarrierInitializedResult;
import com.kms.module.application.shared.dto.barrier.BarrierRekeyedResult;
import com.kms.module.application.shared.dto.barrier.BarrierSealedResult;
import com.kms.module.application.shared.dto.barrier.BarrierStatus;
import com.kms.module.application.shared.dto.barrier.BarrierUnsealedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderRekeyedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderStatusGottenResult;
import com.kms.module.application.shared.exception.AuditRecordingFailedException;
import com.kms.module.application.shared.exception.KmsErrorCode;
import com.kms.module.application.shared.exception.KmsException;
import com.kms.module.application.port.in.barrier.InitializeBarrierUseCase;
import com.kms.module.application.port.in.barrier.RekeyBarrierUseCase;
import com.kms.module.application.port.in.barrier.SealBarrierUseCase;
import com.kms.module.application.port.in.barrier.UnsealBarrierUseCase;
import com.kms.module.application.port.out.audit.AuditRecorderPort;
import com.kms.module.application.port.out.barrier.BarrierProviderPort;
import com.kms.module.application.port.out.cache.CacheCleanerPort;
import com.kms.module.application.port.out.clock.ClockProviderPort;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * 金鑰保險箱命令應用服務（CQRS Command Service）。
 *
 * <p>實作模組 01 的所有寫入型 UseCase（初始化、解封、封存與 Rekey），協調底層
 * {@link BarrierProviderPort}、本地快取聯動清理 {@link CacheCleanerPort}
 * 與應用層管理活動稽核 {@link AuditRecorderPort}。
 *
 * <p>安全不變量：
 * <ul>
 *   <li>{@link #unseal(UnsealBarrierCommand)} 無論成功或失敗，必於 {@code finally} 清零輸入之解封分片。</li>
 *   <li>{@link #seal(SealBarrierCommand)} 封存後必聯動呼叫 {@link CacheCleanerPort#clearAll()} 清零本地 DEK 快取。</li>
 *   <li>所有操作皆記錄 {@link AuditCategory#ADMIN_ACTIVITY} 稽核事件，且支援 Fail-Closed 策略。</li>
 * </ul>
 */
public class BarrierCommandService implements
        InitializeBarrierUseCase,
        UnsealBarrierUseCase,
        SealBarrierUseCase,
        RekeyBarrierUseCase {

    private static final String OP_INITIALIZE = "barrier.initialize";
    private static final String OP_UNSEAL = "barrier.unseal";
    private static final String OP_SEAL = "barrier.seal";
    private static final String OP_REKEY = "barrier.rekey";

    private final BarrierProviderPort barrierProviderPort;
    private final CacheCleanerPort cacheCleanerPort;
    private final AuditRecorderPort auditRecorderPort;
    private final ClockProviderPort clockProviderPort;
    private final BarrierResultAssembler assembler;
    private final boolean auditFailClosed;

    /**
     * 建立保險箱命令應用服務實例。
     *
     * @param barrierProviderPort 底層保險箱驅動 Port
     * @param cacheCleanerPort    本地安全快取清理 Port
     * @param auditRecorderPort   稽核事件記錄 Port
     * @param clockProviderPort   時間來源 Port
     * @param assembler           結果 DTO 組裝器
     * @param auditFailClosed     若為 {@code true}，稽核寫入失敗時將強制拋出 {@link AuditRecordingFailedException}
     */
    public BarrierCommandService(
            BarrierProviderPort barrierProviderPort,
            CacheCleanerPort cacheCleanerPort,
            AuditRecorderPort auditRecorderPort,
            ClockProviderPort clockProviderPort,
            BarrierResultAssembler assembler,
            boolean auditFailClosed
    ) {
        this.barrierProviderPort = Objects.requireNonNull(barrierProviderPort, "barrierProviderPort must not be null");
        this.cacheCleanerPort = Objects.requireNonNull(cacheCleanerPort, "cacheCleanerPort must not be null");
        this.auditRecorderPort = Objects.requireNonNull(auditRecorderPort, "auditRecorderPort must not be null");
        this.clockProviderPort = Objects.requireNonNull(clockProviderPort, "clockProviderPort must not be null");
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
        this.auditFailClosed = auditFailClosed;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public BarrierInitializedResult initialize(InitializeBarrierCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        return executeAudited(OP_INITIALIZE, () -> {
            BarrierProviderInitializedResult payload = barrierProviderPort.initialize(
                    command.secretShares(),
                    command.secretThreshold()
            );
            return assembler.toInitializedResult(payload);
        });
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public BarrierUnsealedResult unseal(UnsealBarrierCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        try {
            return executeAudited(OP_UNSEAL, () -> {
                BarrierProviderStatusGottenResult statusPayload = barrierProviderPort.unseal(command.keyShare());
                return assembler.toUnsealedResult(statusPayload);
            });
        } finally {
            command.keyShare().zeroize();
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public BarrierSealedResult seal(SealBarrierCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        return executeAudited(OP_SEAL, () -> {
            try {
                barrierProviderPort.seal();
            } finally {
                cacheCleanerPort.clearAll();
            }
            return assembler.toSealedResult(BarrierStatus.SEALED, true);
        });
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public BarrierRekeyedResult rekey(RekeyBarrierCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        return executeAudited(OP_REKEY, () -> {
            BarrierProviderRekeyedResult payload = barrierProviderPort.rekey(
                    command.secretShares(),
                    command.secretThreshold()
            );
            return assembler.toRekeyedResult(payload);
        });
    }

    private <T> T executeAudited(String operation, Supplier<T> action) {
        long startMs = clockProviderPort.nowEpochMillis();
        try {
            T result = action.get();
            recordAudit(operation, AuditOutcome.SUCCESS, null, startMs);
            return result;
        } catch (KmsException ex) {
            recordAudit(operation, AuditOutcome.FAILURE, ex.getErrorCode(), startMs);
            throw ex;
        } catch (RuntimeException ex) {
            recordAudit(operation, AuditOutcome.FAILURE, KmsErrorCode.ENGINE_UNAVAILABLE, startMs);
            throw ex;
        }
    }

    private void recordAudit(String operation, AuditOutcome outcome, KmsErrorCode errorCode, long startMs) {
        long nowMs = clockProviderPort.nowEpochMillis();
        long durationMs = Math.max(0L, nowMs - startMs);
        AuditEventRecord event = new AuditEventRecord(
                UUID.randomUUID().toString(),
                AuditCategory.ADMIN_ACTIVITY,
                operation,
                null,
                null,
                barrierProviderPort.providerId(),
                false,
                outcome,
                errorCode,
                durationMs,
                nowMs
        );
        try {
            auditRecorderPort.record(event);
        } catch (RuntimeException auditEx) {
            if (auditFailClosed) {
                throw new AuditRecordingFailedException(
                        "Failed to record mandatory audit event for operation: " + operation,
                        auditEx
                );
            }
        }
    }
}
