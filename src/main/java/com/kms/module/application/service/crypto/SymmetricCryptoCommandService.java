package com.kms.module.application.service.crypto;

import com.kms.module.application.assembler.SymmetricCryptoResultAssembler;
import com.kms.module.application.port.in.crypto.DecryptDataUseCase;
import com.kms.module.application.port.in.crypto.EncryptDataUseCase;
import com.kms.module.application.port.in.crypto.RewrapCiphertextUseCase;
import com.kms.module.application.port.out.audit.AuditRecorderPort;
import com.kms.module.application.port.out.clock.ClockProviderPort;
import com.kms.module.application.port.out.crypto.SymmetricCryptoProviderPort;
import com.kms.module.application.port.out.routing.CryptoBackendRouterPort;
import com.kms.module.application.shared.command.crypto.DecryptDataCommand;
import com.kms.module.application.shared.command.crypto.EncryptDataCommand;
import com.kms.module.application.shared.command.crypto.RewrapCiphertextCommand;
import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.dto.crypto.CiphertextRewrappedResult;
import com.kms.module.application.shared.dto.crypto.DataDecryptedResult;
import com.kms.module.application.shared.dto.crypto.DataEncryptedResult;
import com.kms.module.application.shared.dto.provider.SymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricEncryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricRewrapProviderResult;
import com.kms.module.application.shared.exception.AuditRecordingFailedException;
import com.kms.module.application.shared.exception.KmsErrorCode;
import com.kms.module.application.shared.exception.KmsException;
import com.kms.module.application.shared.exception.ProviderNotFoundException;
import com.kms.module.application.shared.security.AadContext;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KmsCiphertextEnvelope;
import com.kms.module.application.shared.security.SecretBytes;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * 對稱加解密與無明文重加密應用服務（CQRS Command Service）。
 *
 * <p>實作 {@link EncryptDataUseCase}、{@link DecryptDataUseCase} 與 {@link RewrapCiphertextUseCase}：
 * <ul>
 *   <li>統一以 {@code kms:v1:...} 廠商無關密文格式封裝與解析，杜絕 {@code vault:v1:} 廠商鎖定。</li>
 *   <li>強制以確定性 {@code AadContext} 綁定 {@code keyRef} 與業務欄位，防範密文替換攻擊。</li>
 *   <li>同金鑰版本升級優先走原生無明文 {@code rewrap}；跨金鑰遷移於受控記憶體內執行並於 {@code finally} 立即清零。</li>
 *   <li>所有操作統一記錄 {@link AuditCategory#DATA_ACCESS} 脫敏稽核事件（絕不記錄明文或密文）。</li>
 * </ul>
 */
public class SymmetricCryptoCommandService implements
        EncryptDataUseCase,
        DecryptDataUseCase,
        RewrapCiphertextUseCase {

    private static final String OP_ENCRYPT = "crypto.encrypt";
    private static final String OP_DECRYPT = "crypto.decrypt";
    private static final String OP_REWRAP = "crypto.rewrap";

    private final SymmetricCryptoProviderPort singleProviderPort;
    private final CryptoBackendRouterPort routerPort;
    private final AuditRecorderPort auditRecorderPort;
    private final ClockProviderPort clockProviderPort;
    private final SymmetricCryptoResultAssembler assembler;
    private final boolean auditFailClosed;

    /**
     * 建立單一後端對稱加解密應用服務（向下相容建構子）。
     *
     * @param providerPort      底層對稱加解密驅動 Port
     * @param auditRecorderPort 稽核記錄 Port
     * @param clockProviderPort 時間來源 Port
     * @param assembler         對稱加解密結果組裝器
     * @param auditFailClosed   是否啟用 Fail-Closed 稽核保護
     */
    public SymmetricCryptoCommandService(
            SymmetricCryptoProviderPort providerPort,
            AuditRecorderPort auditRecorderPort,
            ClockProviderPort clockProviderPort,
            SymmetricCryptoResultAssembler assembler,
            boolean auditFailClosed
    ) {
        this.singleProviderPort = Objects.requireNonNull(providerPort, "providerPort must not be null");
        this.routerPort = null;
        this.auditRecorderPort = Objects.requireNonNull(auditRecorderPort, "auditRecorderPort must not be null");
        this.clockProviderPort = Objects.requireNonNull(clockProviderPort, "clockProviderPort must not be null");
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
        this.auditFailClosed = auditFailClosed;
    }

    /**
     * 建立支援多後端雙讀單寫之對稱加解密應用服務。
     *
     * @param routerPort        多後端加密路由器 Port（寫入走主力引擎，讀取依密文 {@code providerId} 自動路由）
     * @param auditRecorderPort 稽核記錄 Port
     * @param clockProviderPort 時間來源 Port
     * @param assembler         對稱加解密結果組裝器
     * @param auditFailClosed   是否啟用 Fail-Closed 稽核保護
     */
    public SymmetricCryptoCommandService(
            CryptoBackendRouterPort routerPort,
            AuditRecorderPort auditRecorderPort,
            ClockProviderPort clockProviderPort,
            SymmetricCryptoResultAssembler assembler,
            boolean auditFailClosed
    ) {
        this.singleProviderPort = null;
        this.routerPort = Objects.requireNonNull(routerPort, "routerPort must not be null");
        this.auditRecorderPort = Objects.requireNonNull(auditRecorderPort, "auditRecorderPort must not be null");
        this.clockProviderPort = Objects.requireNonNull(clockProviderPort, "clockProviderPort must not be null");
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
        this.auditFailClosed = auditFailClosed;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public DataEncryptedResult encrypt(EncryptDataCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        KeyRef normalizedRef = command.keyRef().withoutVersion();
        String canonicalPath = normalizedRef.canonicalKeyPath();

        return executeAudited(OP_ENCRYPT, canonicalPath, DataEncryptedResult::keyVersion, () -> {
            byte[] aadBytes = resolveAssociatedData(command.aad(), canonicalPath);
            SymmetricCryptoProviderPort primaryProvider = resolvePrimaryProvider();
            SymmetricEncryptProviderResult encrypted = primaryProvider.encrypt(
                    normalizedRef,
                    command.plaintext(),
                    aadBytes
            );
            return assembler.toEncryptedResult(normalizedRef, encrypted);
        });
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public DataDecryptedResult decrypt(DecryptDataCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        long startMs = clockProviderPort.nowEpochMillis();
        String auditKeyRef = null;
        try {
            KmsCiphertextEnvelope envelope = KmsCiphertextEnvelope.parse(command.encodedCiphertext());
            auditKeyRef = envelope.keyRef().canonicalKeyPath();
            SymmetricCryptoProviderPort sourceProvider = resolveSourceProvider(envelope.providerId());

            byte[] aadBytes = resolveAssociatedData(command.aad(), auditKeyRef);
            SymmetricDecryptProviderResult decrypted = sourceProvider.decrypt(
                    envelope.keyRef(),
                    envelope.keyVersion(),
                    envelope.rawPayloadCopy(),
                    aadBytes
            );
            DataDecryptedResult result = assembler.toDecryptedResult(envelope.keyRef(), decrypted);
            recordAudit(OP_DECRYPT, auditKeyRef, result.keyVersion(), AuditOutcome.SUCCESS, null, startMs);
            return result;
        } catch (KmsException ex) {
            recordAudit(OP_DECRYPT, auditKeyRef, null, AuditOutcome.FAILURE, ex.getErrorCode(), startMs);
            throw ex;
        } catch (RuntimeException ex) {
            recordAudit(OP_DECRYPT, auditKeyRef, null, AuditOutcome.FAILURE, KmsErrorCode.ENGINE_UNAVAILABLE, startMs);
            throw ex;
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public CiphertextRewrappedResult rewrap(RewrapCiphertextCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        long startMs = clockProviderPort.nowEpochMillis();
        String auditKeyRef = null;
        try {
            KmsCiphertextEnvelope envelope = KmsCiphertextEnvelope.parse(command.encodedCiphertext());
            KeyRef sourceRef = envelope.keyRef();
            auditKeyRef = sourceRef.canonicalKeyPath();
            SymmetricCryptoProviderPort sourceProvider = resolveSourceProvider(envelope.providerId());
            SymmetricCryptoProviderPort targetProvider = resolvePrimaryProvider();

            KeyRef targetRef = (command.targetKeyRef() == null)
                    ? sourceRef
                    : command.targetKeyRef().withoutVersion();

            boolean sameProvider = sourceProvider.providerId().equals(targetProvider.providerId());
            boolean sameKey = targetRef.canonicalKeyPath().equals(sourceRef.canonicalKeyPath());
            byte[] sourceAadBytes = resolveAssociatedData(command.aad(), sourceRef.canonicalKeyPath());
            boolean canUseNativeRewrap = sameProvider && sameKey
                    && (sourceAadBytes.length == 0 || sourceProvider.supportsNativeAadRewrap());

            CiphertextRewrappedResult result;
            if (canUseNativeRewrap) {
                SymmetricRewrapProviderResult rewrapped = sourceProvider.rewrap(
                        sourceRef,
                        envelope.keyVersion(),
                        envelope.rawPayloadCopy(),
                        sourceAadBytes
                );
                result = assembler.toNativeRewrappedResult(sourceRef, envelope.keyVersion(), rewrapped);
            } else {
                byte[] targetAadBytes = resolveAssociatedData(command.aad(), targetRef.canonicalKeyPath());
                SymmetricDecryptProviderResult decrypted = sourceProvider.decrypt(
                        sourceRef,
                        envelope.keyVersion(),
                        envelope.rawPayloadCopy(),
                        sourceAadBytes
                );
                try (SecretBytes transientPlaintext = decrypted.plaintext()) {
                    SymmetricEncryptProviderResult reEncrypted = targetProvider.encrypt(
                            targetRef,
                            transientPlaintext,
                            targetAadBytes
                    );
                    result = assembler.toCrossKeyRewrappedResult(targetRef, envelope.keyVersion(), reEncrypted);
                }
            }

            recordAudit(OP_REWRAP, targetRef.canonicalKeyPath(), result.newKeyVersion(), AuditOutcome.SUCCESS, null, startMs);
            return result;
        } catch (KmsException ex) {
            recordAudit(OP_REWRAP, auditKeyRef, null, AuditOutcome.FAILURE, ex.getErrorCode(), startMs);
            throw ex;
        } catch (RuntimeException ex) {
            recordAudit(OP_REWRAP, auditKeyRef, null, AuditOutcome.FAILURE, KmsErrorCode.ENGINE_UNAVAILABLE, startMs);
            throw ex;
        }
    }

    private byte[] resolveAssociatedData(AadContext aad, String canonicalPath) {
        return aad.isEmpty() ? new byte[0] : aad.toCanonicalBytes(canonicalPath);
    }

    private SymmetricCryptoProviderPort resolvePrimaryProvider() {
        return (routerPort != null) ? routerPort.requirePrimarySymmetricProvider() : singleProviderPort;
    }

    private SymmetricCryptoProviderPort resolveSourceProvider(String envelopeProviderId) {
        if (routerPort != null) {
            return routerPort.requireSymmetricProvider(envelopeProviderId);
        }
        if (!singleProviderPort.providerId().equals(envelopeProviderId)) {
            throw new ProviderNotFoundException(
                    "Ciphertext belongs to provider '" + envelopeProviderId
                            + "', which does not match active provider '" + singleProviderPort.providerId() + "'"
            );
        }
        return singleProviderPort;
    }

    private String currentAuditProviderId() {
        return (routerPort != null) ? routerPort.primaryProviderId() : singleProviderPort.providerId();
    }

    private <T> T executeAudited(
            String operation,
            String keyRef,
            Function<T, Integer> versionExtractor,
            Supplier<T> action
    ) {
        long startMs = clockProviderPort.nowEpochMillis();
        try {
            T result = action.get();
            recordAudit(operation, keyRef, versionExtractor.apply(result), AuditOutcome.SUCCESS, null, startMs);
            return result;
        } catch (KmsException ex) {
            recordAudit(operation, keyRef, null, AuditOutcome.FAILURE, ex.getErrorCode(), startMs);
            throw ex;
        } catch (RuntimeException ex) {
            recordAudit(operation, keyRef, null, AuditOutcome.FAILURE, KmsErrorCode.ENGINE_UNAVAILABLE, startMs);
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
                currentAuditProviderId(),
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
