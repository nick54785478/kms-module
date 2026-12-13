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
     * 初始化金鑰保險箱，產生根金鑰、一次性 Shamir 解封分片與初始 Root Token（初始化後預設維持 {@code SEALED}）。
     *
     * @param command 初始化命令（含分片總數 {@code secretShares} 與解封門檻 {@code secretThreshold}）
     * @return {@link BarrierInitializedResult}（含一次性解封分片與 Root Token）
     * @throws KmsException                  若保險箱已初始化或參數不合法
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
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
     * 提交單份解封分片嘗試推進保險箱解封進度；無論成功或失敗，皆於 {@code finally} 強制清零分片記憶體。
     *
     * @param command 解封命令（含 {@code SecretBytes} 封裝之單份解封分片）
     * @return {@link BarrierUnsealedResult}（含最新狀態與目前累計解封進度）
     * @throws KmsException                  若保險箱尚未初始化或分片無效
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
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
            // 安全不變量：分片用畢立即覆寫清零，防止敏感解封憑證殘留於 JVM 堆積記憶體
            command.keyShare().zeroize();
        }
    }

    /**
     * 立即封存鎖定金鑰保險箱，並於 {@code finally} 聯動清除本地所有 DEK 與公鑰快取（防範封存後仍命中殘留快取）。
     *
     * @param command 封存命令
     * @return {@link BarrierSealedResult}（標示已封存且本地快取已清零）
     * @throws KmsException                  若保險箱尚未初始化或底層封存失敗
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
     */
    @Override
    public BarrierSealedResult seal(SealBarrierCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        return executeAudited(OP_SEAL, () -> {
            try {
                barrierProviderPort.seal();
            } finally {
                // 即使底層封存呼叫拋出例外，仍強制清空應用程式端快取以確保安全止損（Fail-Safe）
                cacheCleanerPort.clearAll();
            }
            return assembler.toSealedResult(BarrierStatus.SEALED, true);
        });
    }

    /**
     * 於已解封狀態下更換解封分片配置（舊分片立即作廢，底層既有 Root Key 與所有業務金鑰維持不變）。
     *
     * @param command 更換分片命令（含新分片總數與新解封門檻）
     * @return {@link BarrierRekeyedResult}（含全新解封分片清單與門檻資訊）
     * @throws KmsException                  若保險箱尚未初始化或目前處於封存狀態
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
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

    /**
     * 統一包覆保險箱寫入操作之執行耗時量測、例外分類與 {@link AuditCategory#ADMIN_ACTIVITY} 稽核寫入。
     *
     * @param operation 操作代號（例如 {@code barrier.unseal}、{@code barrier.seal}）
     * @param action    實際執行之商業邏輯回呼
     * @param <T>       回傳結果型別
     * @return {@code action} 之執行結果
     */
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

    /**
     * 寫入脫敏之保險箱管理活動稽核事件；若啟用 {@code auditFailClosed} 且稽核寫入失敗，將強制拋出
     * {@link AuditRecordingFailedException}。
     *
     * @param operation 操作代號
     * @param outcome   執行結果（成功或失敗）
     * @param errorCode 失敗時之 KMS 錯誤碼（成功時為 {@code null}）
     * @param startMs   操作起始時間戳（毫秒）
     * @throws AuditRecordingFailedException 當 {@code auditFailClosed = true} 且稽核寫入發生異常時拋出
     */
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
