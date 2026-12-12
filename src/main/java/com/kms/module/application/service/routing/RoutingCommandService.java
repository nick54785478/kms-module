package com.kms.module.application.service.routing;

import com.kms.module.application.assembler.RoutingResultAssembler;
import com.kms.module.application.port.in.routing.MigrateCiphertextBackendUseCase;
import com.kms.module.application.port.in.routing.SwitchPrimaryBackendUseCase;
import com.kms.module.application.port.out.audit.AuditRecorderPort;
import com.kms.module.application.port.out.cache.CacheCleanerPort;
import com.kms.module.application.port.out.clock.ClockProviderPort;
import com.kms.module.application.port.out.crypto.SymmetricCryptoProviderPort;
import com.kms.module.application.port.out.envelope.DataKeyGeneratorPort;
import com.kms.module.application.port.out.envelope.LocalAeadEncryptorPort;
import com.kms.module.application.port.out.routing.CryptoBackendRouterPort;
import com.kms.module.application.shared.command.routing.MigrateCiphertextBackendCommand;
import com.kms.module.application.shared.command.routing.SwitchPrimaryBackendCommand;
import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.dto.provider.DataKeyGeneratedProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricEncryptProviderResult;
import com.kms.module.application.shared.dto.provider.SymmetricRewrapProviderResult;
import com.kms.module.application.shared.dto.routing.CiphertextMigratedResult;
import com.kms.module.application.shared.dto.routing.PrimaryBackendSwitchedResult;
import com.kms.module.application.shared.exception.AuditRecordingFailedException;
import com.kms.module.application.shared.exception.IntegrityCheckFailedException;
import com.kms.module.application.shared.exception.KmsErrorCode;
import com.kms.module.application.shared.exception.KmsException;
import com.kms.module.application.shared.security.AadContext;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KmsCiphertextEnvelope;
import com.kms.module.application.shared.security.KmsEnvelopeCodec;
import com.kms.module.application.shared.security.KmsEnvelopeCodec.ParsedSingleEnvelope;
import com.kms.module.application.shared.security.SecretBytes;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.UUID;

/**
 * 多後端路由切換與跨後端密文遷移應用服務（CQRS Command Service）。
 *
 * <p>實作 {@link SwitchPrimaryBackendUseCase} 與 {@link MigrateCiphertextBackendUseCase}：
 * <ul>
 *   <li>動態切換主力寫入後端引擎時，立即呼叫 {@link CacheCleanerPort#clearAll()} 清零所有舊引擎 DEK／公鑰快取。</li>
 *   <li>跨後端遷移支援自動偵測 {@code kms:v1:...} 之對稱模式（{@code 0x01}）與信封模式（{@code 0x02}），
 *       經雙讀自來源引擎解開後以目標引擎與目標金鑰重封，並於 {@code finally} 徹底清零明文與 DEK。</li>
 * </ul>
 */
public class RoutingCommandService implements
        SwitchPrimaryBackendUseCase,
        MigrateCiphertextBackendUseCase {

    private static final String OP_SWITCH_PRIMARY = "routing.switchPrimary";
    private static final String OP_MIGRATE_CIPHERTEXT = "routing.migrateCiphertext";
    private static final String MODE_SYMMETRIC = "SYMMETRIC";
    private static final String MODE_ENVELOPE = "ENVELOPE";
    private static final byte BYTE_SYMMETRIC_MODE = 0x01;
    private static final byte BYTE_ENVELOPE_MODE = 0x02;

    private final CryptoBackendRouterPort routerPort;
    private final LocalAeadEncryptorPort localAeadEncryptorPort;
    private final CacheCleanerPort cacheCleanerPort;
    private final AuditRecorderPort auditRecorderPort;
    private final ClockProviderPort clockProviderPort;
    private final RoutingResultAssembler assembler;
    private final boolean auditFailClosed;

    /**
     * 建立多後端路由命令應用服務。
     *
     * @param routerPort             多後端路由器 Port
     * @param localAeadEncryptorPort 本地 AEAD 加密器 Port（供信封密文跨後端遷移使用）
     * @param cacheCleanerPort       本地安全快取清理 Port
     * @param auditRecorderPort      稽核記錄 Port
     * @param clockProviderPort      時間來源 Port
     * @param assembler              路由結果組裝器
     * @param auditFailClosed        是否啟用 Fail-Closed 稽核保護
     */
    public RoutingCommandService(
            CryptoBackendRouterPort routerPort,
            LocalAeadEncryptorPort localAeadEncryptorPort,
            CacheCleanerPort cacheCleanerPort,
            AuditRecorderPort auditRecorderPort,
            ClockProviderPort clockProviderPort,
            RoutingResultAssembler assembler,
            boolean auditFailClosed
    ) {
        this.routerPort = Objects.requireNonNull(routerPort, "routerPort must not be null");
        this.localAeadEncryptorPort = Objects.requireNonNull(
                localAeadEncryptorPort,
                "localAeadEncryptorPort must not be null"
        );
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
    public PrimaryBackendSwitchedResult switchPrimaryBackend(SwitchPrimaryBackendCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        long startMs = clockProviderPort.nowEpochMillis();
        try {
            String previousProvider = routerPort.switchPrimaryProvider(command.targetProviderId());
            cacheCleanerPort.clearAll();
            PrimaryBackendSwitchedResult result = assembler.toSwitchedResult(
                    previousProvider,
                    command.targetProviderId(),
                    true
            );
            recordAudit(
                    AuditCategory.ADMIN_ACTIVITY,
                    OP_SWITCH_PRIMARY,
                    command.targetProviderId(),
                    null,
                    AuditOutcome.SUCCESS,
                    null,
                    startMs
            );
            return result;
        } catch (KmsException ex) {
            recordAudit(
                    AuditCategory.ADMIN_ACTIVITY,
                    OP_SWITCH_PRIMARY,
                    command.targetProviderId(),
                    null,
                    AuditOutcome.FAILURE,
                    ex.getErrorCode(),
                    startMs
            );
            throw ex;
        } catch (RuntimeException ex) {
            recordAudit(
                    AuditCategory.ADMIN_ACTIVITY,
                    OP_SWITCH_PRIMARY,
                    command.targetProviderId(),
                    null,
                    AuditOutcome.FAILURE,
                    KmsErrorCode.ENGINE_UNAVAILABLE,
                    startMs
            );
            throw ex;
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public CiphertextMigratedResult migrateCiphertext(MigrateCiphertextBackendCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        long startMs = clockProviderPort.nowEpochMillis();
        String auditKeyRef = null;
        try {
            byte modeByte = detectCiphertextMode(command.encodedCiphertext());
            String resolvedTargetProvider = (command.targetProviderId() == null)
                    ? routerPort.primaryProviderId()
                    : command.targetProviderId();

            CiphertextMigratedResult result;
            if (modeByte == BYTE_SYMMETRIC_MODE) {
                result = migrateSymmetric(command, resolvedTargetProvider);
            } else if (modeByte == BYTE_ENVELOPE_MODE) {
                result = migrateEnvelope(command, resolvedTargetProvider);
            } else {
                throw new IntegrityCheckFailedException("Unsupported kms:v1 ciphertext binary mode byte");
            }
            auditKeyRef = result.targetKeyRef();
            recordAudit(
                    AuditCategory.DATA_ACCESS,
                    OP_MIGRATE_CIPHERTEXT,
                    auditKeyRef,
                    result.newKeyVersion(),
                    AuditOutcome.SUCCESS,
                    null,
                    startMs
            );
            return result;
        } catch (KmsException ex) {
            recordAudit(
                    AuditCategory.DATA_ACCESS,
                    OP_MIGRATE_CIPHERTEXT,
                    auditKeyRef,
                    null,
                    AuditOutcome.FAILURE,
                    ex.getErrorCode(),
                    startMs
            );
            throw ex;
        } catch (RuntimeException ex) {
            recordAudit(
                    AuditCategory.DATA_ACCESS,
                    OP_MIGRATE_CIPHERTEXT,
                    auditKeyRef,
                    null,
                    AuditOutcome.FAILURE,
                    KmsErrorCode.ENGINE_UNAVAILABLE,
                    startMs
            );
            throw ex;
        }
    }

    private CiphertextMigratedResult migrateSymmetric(
            MigrateCiphertextBackendCommand command,
            String targetProviderId
    ) {
        KmsCiphertextEnvelope sourceEnvelope = KmsCiphertextEnvelope.parse(command.encodedCiphertext());
        String sourceProviderId = sourceEnvelope.providerId();
        KeyRef sourceKeyRef = sourceEnvelope.keyRef();
        KeyRef targetKeyRef = (command.targetKeyRef() == null)
                ? sourceKeyRef
                : command.targetKeyRef().withoutVersion();

        SymmetricCryptoProviderPort sourceProvider = routerPort.requireSymmetricProvider(sourceProviderId);
        SymmetricCryptoProviderPort targetProvider = routerPort.requireSymmetricProvider(targetProviderId);

        boolean sameProvider = sourceProviderId.equals(targetProviderId);
        boolean sameKey = sourceKeyRef.canonicalKeyPath().equals(targetKeyRef.canonicalKeyPath());
        byte[] sourceAad = resolveSymmetricAad(command.aad(), sourceKeyRef.canonicalKeyPath());
        boolean canUseNativeRewrap = sameProvider && sameKey
                && (sourceAad.length == 0 || sourceProvider.supportsNativeAadRewrap());

        if (canUseNativeRewrap) {
            SymmetricRewrapProviderResult rewrapped = sourceProvider.rewrap(
                    sourceKeyRef,
                    sourceEnvelope.keyVersion(),
                    sourceEnvelope.rawPayloadCopy(),
                    sourceAad
            );
            String encoded = KmsCiphertextEnvelope.create(
                    rewrapped.providerId(),
                    targetKeyRef,
                    rewrapped.newKeyVersion(),
                    rewrapped.rawCiphertext()
            ).encode();
            return assembler.toMigratedResult(
                    encoded,
                    MODE_SYMMETRIC,
                    sourceProviderId,
                    rewrapped.providerId(),
                    sourceKeyRef.canonicalKeyPath(),
                    targetKeyRef.canonicalKeyPath(),
                    sourceEnvelope.keyVersion(),
                    rewrapped.newKeyVersion(),
                    false
            );
        }

        byte[] targetAad = resolveSymmetricAad(command.aad(), targetKeyRef.canonicalKeyPath());
        SymmetricDecryptProviderResult decrypted = sourceProvider.decrypt(
                sourceKeyRef,
                sourceEnvelope.keyVersion(),
                sourceEnvelope.rawPayloadCopy(),
                sourceAad
        );
        try (SecretBytes transientPlaintext = decrypted.plaintext()) {
            SymmetricEncryptProviderResult reEncrypted = targetProvider.encrypt(
                    targetKeyRef,
                    transientPlaintext,
                    targetAad
            );
            String encoded = KmsCiphertextEnvelope.create(
                    reEncrypted.providerId(),
                    targetKeyRef,
                    reEncrypted.keyVersion(),
                    reEncrypted.rawCiphertext()
            ).encode();
            return assembler.toMigratedResult(
                    encoded,
                    MODE_SYMMETRIC,
                    sourceProviderId,
                    reEncrypted.providerId(),
                    sourceKeyRef.canonicalKeyPath(),
                    targetKeyRef.canonicalKeyPath(),
                    sourceEnvelope.keyVersion(),
                    reEncrypted.keyVersion(),
                    true
            );
        }
    }

    private CiphertextMigratedResult migrateEnvelope(
            MigrateCiphertextBackendCommand command,
            String targetProviderId
    ) {
        ParsedSingleEnvelope parsed = KmsEnvelopeCodec.parseSingleRecord(command.encodedCiphertext());
        String sourceProviderId = parsed.providerId();
        KeyRef sourceKeyRef = parsed.keyRef();
        KeyRef targetKeyRef = (command.targetKeyRef() == null)
                ? sourceKeyRef
                : command.targetKeyRef().withoutVersion();

        DataKeyGeneratorPort sourceProvider = routerPort.requireDataKeyProvider(sourceProviderId);
        DataKeyGeneratorPort targetProvider = routerPort.requireDataKeyProvider(targetProviderId);

        try (SecretBytes sourceDek = sourceProvider.decryptDataKey(
                sourceKeyRef,
                parsed.keyVersion(),
                parsed.encryptedDek()
        )) {
            byte[] sourceBoundAad = KmsEnvelopeCodec.buildBoundAad(
                    parsed.headerBytes(),
                    sourceKeyRef.canonicalKeyPath(),
                    command.aad()
            );
            try (SecretBytes transientPlaintext = localAeadEncryptorPort.decryptAead(
                    sourceDek,
                    parsed.aeadCipherPayload(),
                    sourceBoundAad
            )) {
                DataKeyGeneratedProviderResult targetDataKey = targetProvider.generateDataKey(targetKeyRef);
                try (SecretBytes targetDek = targetDataKey.plaintextDek()) {
                    byte[] newHeaderBytes = KmsEnvelopeCodec.encodeSingleHeader(
                            targetDataKey.providerId(),
                            targetKeyRef,
                            targetDataKey.keyVersion(),
                            targetDataKey.encryptedDek()
                    );
                    byte[] targetBoundAad = KmsEnvelopeCodec.buildBoundAad(
                            newHeaderBytes,
                            targetKeyRef.canonicalKeyPath(),
                            command.aad()
                    );
                    byte[] plaintextCopy = transientPlaintext.copyOut();
                    byte[] newAeadPayload;
                    try {
                        newAeadPayload = localAeadEncryptorPort.encryptAead(targetDek, plaintextCopy, targetBoundAad);
                    } finally {
                        Arrays.fill(plaintextCopy, (byte) 0);
                    }
                    String newEncoded = KmsEnvelopeCodec.encodeSingleRecord(newHeaderBytes, newAeadPayload);
                    return assembler.toMigratedResult(
                            newEncoded,
                            MODE_ENVELOPE,
                            sourceProviderId,
                            targetDataKey.providerId(),
                            sourceKeyRef.canonicalKeyPath(),
                            targetKeyRef.canonicalKeyPath(),
                            parsed.keyVersion(),
                            targetDataKey.keyVersion(),
                            true
                    );
                }
            }
        }
    }

    private byte detectCiphertextMode(String encodedCiphertext) {
        String trimmed = encodedCiphertext.trim();
        if (!trimmed.startsWith(KmsCiphertextEnvelope.PREFIX_V1)
                || trimmed.length() <= KmsCiphertextEnvelope.PREFIX_V1.length()) {
            throw new IntegrityCheckFailedException("Malformed ciphertext: missing or invalid 'kms:v1:' prefix");
        }
        String b64 = trimmed.substring(KmsCiphertextEnvelope.PREFIX_V1.length());
        try {
            byte[] decoded = Base64.getUrlDecoder().decode(b64);
            if (decoded.length == 0) {
                throw new IntegrityCheckFailedException("Malformed ciphertext: empty payload");
            }
            return decoded[0];
        } catch (IllegalArgumentException ex) {
            throw new IntegrityCheckFailedException("Malformed ciphertext: invalid Base64Url encoding", ex);
        }
    }

    private byte[] resolveSymmetricAad(AadContext aad, String canonicalPath) {
        return aad.isEmpty() ? new byte[0] : aad.toCanonicalBytes(canonicalPath);
    }

    private void recordAudit(
            AuditCategory category,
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
                category,
                operation,
                keyRef,
                keyVersion,
                routerPort.primaryProviderId(),
                false,
                outcome,
                errorCode,
                durationMs,
                nowMs
        );
        try {
            auditRecorderPort.record(event);
        } catch (RuntimeException ex) {
            if (auditFailClosed) {
                throw new AuditRecordingFailedException("Audit recording failed in fail-closed mode", ex);
            }
        }
    }
}
