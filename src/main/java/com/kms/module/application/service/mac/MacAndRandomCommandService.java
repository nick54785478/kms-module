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
     * 使用指定 MAC 金鑰（預設最新版，或指定歷史版本）計算 HMAC-SHA256／HMAC-SHA512 訊息驗證碼。
     *
     * <p>成功與失敗皆會寫入脫敏之 {@link AuditCategory#DATA_ACCESS} 稽核事件，絕不記錄輸入資料或計算出之 MAC 標籤。
     *
     * @param command MAC 計算命令（含 MAC 金鑰路徑與原始資料位元組）
     * @return {@link MacSignedResult}（含 MAC 標籤、實際計算版本號、演算法與 Provider 識別）
     * @throws KmsException                  若金鑰不存在、用途非 {@code MAC}、版本不可用或保險箱封存
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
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
     * 使用指定 MAC 金鑰（支援帶入 `/versions/{v}` 驗證輪換前之歷史 MAC）以常數時間比對驗證 HMAC 標籤。
     *
     * <p>註：即使比對結果為 {@code valid = false}，只要驗證流程正常完成，稽核結果仍記錄為 {@link AuditOutcome#SUCCESS}。
     *
     * @param command MAC 驗證命令（含金鑰路徑、原始資料與待驗證 MAC 標籤）
     * @return {@link MacVerifiedResult}（含驗證通過與否、驗證版本號、演算法與 Provider 識別）
     * @throws KmsException                  若金鑰不存在、用途非 {@code MAC}、版本不可用或保險箱封存
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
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
     * 向底層密碼學安全隨機數產生器（CSPRNG／HSM 熵源）產生指定長度（8 ～ 1024 bytes）之隨機位元組。
     *
     * <p>隨機數本體封裝於 {@code SecretBytes} 回傳，稽核事件僅記錄操作狀態與耗時，絕不輸出亂數內容。
     *
     * @param command 安全隨機數命令（含長度位元組數與熵源名稱）
     * @return {@link RandomBytesGeneratedResult}
     * @throws KmsException                  若長度超界或保險箱封存
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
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
            // 隨機數產生不綁定特定金鑰，因此稽核之 keyRef 與 keyVersion 皆為 null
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

    /**
     * 建構並寫入脫敏之 MAC／安全隨機數資料存取稽核事件；啟用 {@code auditFailClosed} 時稽核寫入失敗將強制中斷請求。
     *
     * @param operation  操作代號（{@code mac.sign}／{@code mac.verify}／{@code random.generate}）
     * @param keyRef     正規化金鑰路徑（隨機數產生時為 {@code null}）
     * @param keyVersion 實際使用之金鑰版本號（隨機數產生或失敗時為 {@code null}）
     * @param outcome    執行結果（成功或失敗）
     * @param errorCode  失敗時之 KMS 錯誤碼（成功時為 {@code null}）
     * @param startMs    操作起始時間戳（毫秒）
     * @throws AuditRecordingFailedException 當 {@code auditFailClosed = true} 且稽核寫入失敗時拋出
     */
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
