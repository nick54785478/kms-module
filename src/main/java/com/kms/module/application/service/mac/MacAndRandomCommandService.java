package com.kms.module.application.service.mac;

import com.kms.module.application.assembler.MacAndRandomResultAssembler;
import com.kms.module.application.port.in.mac.GenerateRandomBytesUseCase;
import com.kms.module.application.port.in.mac.SignMacUseCase;
import com.kms.module.application.port.in.mac.VerifyMacUseCase;
import com.kms.module.application.port.out.audit.AuditRecorderPort;
import com.kms.module.application.port.out.clock.ClockProviderPort;
import com.kms.module.application.port.out.mac.MacAndRandomProviderPort;
import com.kms.module.application.shared.command.mac.GenerateRandomBytesCommand;
import com.kms.module.application.shared.command.mac.SignMacCommand;
import com.kms.module.application.shared.command.mac.VerifyMacCommand;
import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.dto.mac.MacSignedResult;
import com.kms.module.application.shared.dto.mac.MacVerifiedResult;
import com.kms.module.application.shared.dto.mac.RandomBytesGeneratedResult;
import com.kms.module.application.shared.dto.provider.MacSignProviderResult;
import com.kms.module.application.shared.dto.provider.MacVerifyProviderResult;
import com.kms.module.application.shared.dto.provider.RandomBytesProviderResult;
import com.kms.module.application.shared.exception.AuditRecordingFailedException;
import com.kms.module.application.shared.exception.KmsErrorCode;
import com.kms.module.application.shared.exception.KmsException;
import java.util.Objects;
import java.util.UUID;

/**
 * 訊息驗證碼（HMAC）與安全隨機數應用服務（CQRS Command Service）。
 *
 * <p>實作 {@link SignMacUseCase}、{@link VerifyMacUseCase} 與 {@link GenerateRandomBytesUseCase}，
 * 統一記錄脫敏之 {@link AuditCategory#DATA_ACCESS} 稽核事件（絕不記錄 MAC 值或隨機位元組）。
 */
public class MacAndRandomCommandService implements
        SignMacUseCase,
        VerifyMacUseCase,
        GenerateRandomBytesUseCase {

    private static final String OP_MAC_SIGN = "mac.sign";
    private static final String OP_MAC_VERIFY = "mac.verify";
    private static final String OP_RANDOM = "random.generate";

    private final MacAndRandomProviderPort providerPort;
    private final AuditRecorderPort auditRecorderPort;
    private final ClockProviderPort clockProviderPort;
    private final MacAndRandomResultAssembler assembler;
    private final boolean auditFailClosed;

    /**
     * 建立訊息驗證碼與安全隨機數應用服務。
     *
     * @param providerPort      底層 MAC 與隨機數驅動 Port
     * @param auditRecorderPort 稽核記錄 Port
     * @param clockProviderPort 時間來源 Port
     * @param assembler         結果組裝器
     * @param auditFailClosed   是否啟用 Fail-Closed 稽核保護
     */
    public MacAndRandomCommandService(
            MacAndRandomProviderPort providerPort,
            AuditRecorderPort auditRecorderPort,
            ClockProviderPort clockProviderPort,
            MacAndRandomResultAssembler assembler,
            boolean auditFailClosed
    ) {
        this.providerPort = Objects.requireNonNull(providerPort, "providerPort must not be null");
        this.auditRecorderPort = Objects.requireNonNull(auditRecorderPort, "auditRecorderPort must not be null");
        this.clockProviderPort = Objects.requireNonNull(clockProviderPort, "clockProviderPort must not be null");
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
        this.auditFailClosed = auditFailClosed;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public MacSignedResult macSign(SignMacCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        String canonicalPath = command.keyRef().canonicalKeyPath();
        long startMs = clockProviderPort.nowEpochMillis();
        try {
            MacSignProviderResult signed = providerPort.macSign(command.keyRef(), command.data());
            MacSignedResult result = assembler.toMacSignedResult(command.keyRef(), signed);
            recordAudit(OP_MAC_SIGN, canonicalPath, result.keyVersion(), AuditOutcome.SUCCESS, null, startMs);
            return result;
        } catch (KmsException ex) {
            recordAudit(OP_MAC_SIGN, canonicalPath, null, AuditOutcome.FAILURE, ex.getErrorCode(), startMs);
            throw ex;
        } catch (RuntimeException ex) {
            recordAudit(OP_MAC_SIGN, canonicalPath, null, AuditOutcome.FAILURE, KmsErrorCode.ENGINE_UNAVAILABLE, startMs);
            throw ex;
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public MacVerifiedResult macVerify(VerifyMacCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        String canonicalPath = command.keyRef().canonicalKeyPath();
        long startMs = clockProviderPort.nowEpochMillis();
        try {
            MacVerifyProviderResult verified = providerPort.macVerify(
                    command.keyRef(),
                    command.data(),
                    command.mac()
            );
            MacVerifiedResult result = assembler.toMacVerifiedResult(command.keyRef(), verified);
            recordAudit(OP_MAC_VERIFY, canonicalPath, result.keyVersion(), AuditOutcome.SUCCESS, null, startMs);
            return result;
        } catch (KmsException ex) {
            recordAudit(OP_MAC_VERIFY, canonicalPath, null, AuditOutcome.FAILURE, ex.getErrorCode(), startMs);
            throw ex;
        } catch (RuntimeException ex) {
            recordAudit(OP_MAC_VERIFY, canonicalPath, null, AuditOutcome.FAILURE, KmsErrorCode.ENGINE_UNAVAILABLE, startMs);
            throw ex;
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public RandomBytesGeneratedResult generateRandomBytes(GenerateRandomBytesCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        long startMs = clockProviderPort.nowEpochMillis();
        try {
            RandomBytesProviderResult generated = providerPort.generateRandomBytes(
                    command.lengthBytes(),
                    command.entropySource()
            );
            RandomBytesGeneratedResult result = assembler.toRandomBytesResult(command.lengthBytes(), generated);
            recordAudit(OP_RANDOM, null, null, AuditOutcome.SUCCESS, null, startMs);
            return result;
        } catch (KmsException ex) {
            recordAudit(OP_RANDOM, null, null, AuditOutcome.FAILURE, ex.getErrorCode(), startMs);
            throw ex;
        } catch (RuntimeException ex) {
            recordAudit(OP_RANDOM, null, null, AuditOutcome.FAILURE, KmsErrorCode.ENGINE_UNAVAILABLE, startMs);
            throw ex;
        }
    }

    private void recordAudit(
            String operation,
            String keyRef,
            Integer keyVersion,
            AuditOutcome outcome,
            KmsErrorCode errorCode,
            long startMs
    ) {
        long nowMs = clockProviderPort.nowEpochMillis();
        long durationMs = Math.max(0L, nowMs - startMs);
        AuditEventRecord event = new AuditEventRecord(
                UUID.randomUUID().toString(),
                AuditCategory.DATA_ACCESS,
                operation,
                keyRef,
                keyVersion,
                providerPort.providerId(),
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
