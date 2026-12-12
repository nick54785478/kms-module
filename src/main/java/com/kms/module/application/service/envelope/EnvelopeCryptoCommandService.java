package com.kms.module.application.service.envelope;

import com.kms.module.application.assembler.EnvelopeCryptoResultAssembler;
import com.kms.module.application.port.in.envelope.OpenDataUseCase;
import com.kms.module.application.port.in.envelope.OpenStreamUseCase;
import com.kms.module.application.port.in.envelope.SealDataUseCase;
import com.kms.module.application.port.in.envelope.SealStreamUseCase;
import com.kms.module.application.port.out.audit.AuditRecorderPort;
import com.kms.module.application.port.out.clock.ClockProviderPort;
import com.kms.module.application.port.out.envelope.DataKeyGeneratorPort;
import com.kms.module.application.port.out.envelope.DekCacheProviderPort;
import com.kms.module.application.port.out.envelope.LocalAeadEncryptorPort;
import com.kms.module.application.port.out.routing.CryptoBackendRouterPort;
import com.kms.module.application.shared.command.envelope.OpenDataCommand;
import com.kms.module.application.shared.command.envelope.OpenStreamCommand;
import com.kms.module.application.shared.command.envelope.SealDataCommand;
import com.kms.module.application.shared.command.envelope.SealStreamCommand;
import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.dto.envelope.DataOpenedResult;
import com.kms.module.application.shared.dto.envelope.DataSealedResult;
import com.kms.module.application.shared.dto.provider.DataKeyGeneratedProviderResult;
import com.kms.module.application.shared.exception.AuditRecordingFailedException;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.exception.KmsEngineUnavailableException;
import com.kms.module.application.shared.exception.KmsErrorCode;
import com.kms.module.application.shared.exception.KmsException;
import com.kms.module.application.shared.exception.ProviderNotFoundException;
import com.kms.module.application.shared.security.DekCachePolicy;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KmsEnvelopeCodec;
import com.kms.module.application.shared.security.KmsEnvelopeCodec.ParsedSingleEnvelope;
import com.kms.module.application.shared.security.KmsEnvelopeCodec.ParsedStreamHeader;
import com.kms.module.application.shared.security.SecretBytes;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * 信封加密與大檔案串流分塊加密應用服務（CQRS Command Service）。
 *
 * <p>實作模組 04 全部 4 個 UseCase（{@link SealDataUseCase}、{@link OpenDataUseCase}、
 * {@link SealStreamUseCase}、{@link OpenStreamUseCase}）：
 * <ul>
 *   <li>單筆信封加密：優先查詢三維安全 DEK 快取（TTL / MaxMessages / MaxBytes），未命中始向底層申請新 DEK，
 *       並以完整標頭＋業務 AAD 組成 BoundAAD 進行本地 AES-256-GCM 加速加密。</li>
 *   <li>大檔案串流加密：每次皆申請專屬一次性 DEK（絕不進快取），寫入自描述串流標頭並委派分塊串流 AEAD。</li>
 *   <li>所有暫存 DEK 與明文複本必於 {@code finally} 立即清零，並記錄 {@link AuditCategory#DATA_ACCESS} 稽核事件。</li>
 * </ul>
 */
public class EnvelopeCryptoCommandService implements
        SealDataUseCase,
        OpenDataUseCase,
        SealStreamUseCase,
        OpenStreamUseCase {

    private static final String OP_SEAL = "envelope.seal";
    private static final String OP_OPEN = "envelope.open";
    private static final String OP_SEAL_STREAM = "envelope.sealStream";
    private static final String OP_OPEN_STREAM = "envelope.openStream";

    private final DataKeyGeneratorPort singleDataKeyGeneratorPort;
    private final CryptoBackendRouterPort routerPort;
    private final DekCacheProviderPort dekCacheProviderPort;
    private final LocalAeadEncryptorPort localAeadEncryptorPort;
    private final AuditRecorderPort auditRecorderPort;
    private final ClockProviderPort clockProviderPort;
    private final EnvelopeCryptoResultAssembler assembler;
    private final DekCachePolicy dekCachePolicy;
    private final boolean auditFailClosed;

    /**
     * 建立單一後端信封加密與串流應用服務（向下相容建構子）。
     *
     * @param dataKeyGeneratorPort   底層 DataKey 生成／解包 Port
     * @param dekCacheProviderPort   DEK 三維安全快取 Port
     * @param localAeadEncryptorPort 本地 AES-GCM 與串流 AEAD 加密器 Port
     * @param auditRecorderPort      稽核記錄 Port
     * @param clockProviderPort      時間來源 Port
     * @param assembler              結果組裝器
     * @param dekCachePolicy         DEK 三維安全快取策略
     * @param auditFailClosed        是否啟用 Fail-Closed 稽核保護
     */
    public EnvelopeCryptoCommandService(
            DataKeyGeneratorPort dataKeyGeneratorPort,
            DekCacheProviderPort dekCacheProviderPort,
            LocalAeadEncryptorPort localAeadEncryptorPort,
            AuditRecorderPort auditRecorderPort,
            ClockProviderPort clockProviderPort,
            EnvelopeCryptoResultAssembler assembler,
            DekCachePolicy dekCachePolicy,
            boolean auditFailClosed
    ) {
        this.singleDataKeyGeneratorPort = Objects.requireNonNull(
                dataKeyGeneratorPort,
                "dataKeyGeneratorPort must not be null"
        );
        this.routerPort = null;
        this.dekCacheProviderPort = Objects.requireNonNull(dekCacheProviderPort, "dekCacheProviderPort must not be null");
        this.localAeadEncryptorPort = Objects.requireNonNull(localAeadEncryptorPort, "localAeadEncryptorPort must not be null");
        this.auditRecorderPort = Objects.requireNonNull(auditRecorderPort, "auditRecorderPort must not be null");
        this.clockProviderPort = Objects.requireNonNull(clockProviderPort, "clockProviderPort must not be null");
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
        this.dekCachePolicy = Objects.requireNonNull(dekCachePolicy, "dekCachePolicy must not be null");
        this.auditFailClosed = auditFailClosed;
    }

    /**
     * 建立支援多後端雙讀單寫之信封加密與串流應用服務。
     *
     * @param routerPort             多後端加密路由器 Port
     * @param dekCacheProviderPort   DEK 三維安全快取 Port
     * @param localAeadEncryptorPort 本地 AES-GCM 與串流 AEAD 加密器 Port
     * @param auditRecorderPort      稽核記錄 Port
     * @param clockProviderPort      時間來源 Port
     * @param assembler              結果組裝器
     * @param dekCachePolicy         DEK 三維安全快取策略
     * @param auditFailClosed        是否啟用 Fail-Closed 稽核保護
     */
    public EnvelopeCryptoCommandService(
            CryptoBackendRouterPort routerPort,
            DekCacheProviderPort dekCacheProviderPort,
            LocalAeadEncryptorPort localAeadEncryptorPort,
            AuditRecorderPort auditRecorderPort,
            ClockProviderPort clockProviderPort,
            EnvelopeCryptoResultAssembler assembler,
            DekCachePolicy dekCachePolicy,
            boolean auditFailClosed
    ) {
        this.singleDataKeyGeneratorPort = null;
        this.routerPort = Objects.requireNonNull(routerPort, "routerPort must not be null");
        this.dekCacheProviderPort = Objects.requireNonNull(dekCacheProviderPort, "dekCacheProviderPort must not be null");
        this.localAeadEncryptorPort = Objects.requireNonNull(localAeadEncryptorPort, "localAeadEncryptorPort must not be null");
        this.auditRecorderPort = Objects.requireNonNull(auditRecorderPort, "auditRecorderPort must not be null");
        this.clockProviderPort = Objects.requireNonNull(clockProviderPort, "clockProviderPort must not be null");
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
        this.dekCachePolicy = Objects.requireNonNull(dekCachePolicy, "dekCachePolicy must not be null");
        this.auditFailClosed = auditFailClosed;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public DataSealedResult seal(SealDataCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        KeyRef normalizedRef = command.keyRef().withoutVersion();
        String canonicalPath = normalizedRef.canonicalKeyPath();
        long startMs = clockProviderPort.nowEpochMillis();
        boolean cacheHit = false;
        try {
            int messageBytes = command.plaintext().length();
            DataKeyGeneratedProviderResult dataKey = null;
            if (dekCachePolicy.enabled()) {
                Optional<DataKeyGeneratedProviderResult> cached =
                        dekCacheProviderPort.acquireForEncrypt(normalizedRef, messageBytes);
                if (cached.isPresent()) {
                    dataKey = cached.get();
                    cacheHit = true;
                }
            }
            if (dataKey == null) {
                dataKey = resolvePrimaryDataKeyProvider().generateDataKey(normalizedRef);
                if (dekCachePolicy.enabled() && messageBytes <= dekCachePolicy.maxBytes()) {
                    dekCacheProviderPort.storeForEncrypt(normalizedRef, dataKey, messageBytes);
                }
            }

            try (SecretBytes dek = dataKey.plaintextDek()) {
                byte[] headerBytes = KmsEnvelopeCodec.encodeSingleHeader(
                        dataKey.providerId(),
                        normalizedRef,
                        dataKey.keyVersion(),
                        dataKey.encryptedDek()
                );
                byte[] boundAad = KmsEnvelopeCodec.buildBoundAad(headerBytes, canonicalPath, command.aad());
                byte[] plaintextCopy = command.plaintext().copyOut();
                byte[] aeadPayload;
                try {
                    aeadPayload = localAeadEncryptorPort.encryptAead(dek, plaintextCopy, boundAad);
                } finally {
                    Arrays.fill(plaintextCopy, (byte) 0);
                }
                String encoded = KmsEnvelopeCodec.encodeSingleRecord(headerBytes, aeadPayload);
                DataSealedResult result = assembler.toSealedResult(
                        encoded,
                        normalizedRef,
                        dataKey.keyVersion(),
                        dataKey.providerId(),
                        cacheHit
                );
                recordAudit(OP_SEAL, canonicalPath, result.keyVersion(), cacheHit, AuditOutcome.SUCCESS, null, startMs);
                return result;
            }
        } catch (KmsException ex) {
            recordAudit(OP_SEAL, canonicalPath, null, cacheHit, AuditOutcome.FAILURE, ex.getErrorCode(), startMs);
            throw ex;
        } catch (RuntimeException ex) {
            recordAudit(OP_SEAL, canonicalPath, null, cacheHit, AuditOutcome.FAILURE, KmsErrorCode.ENGINE_UNAVAILABLE, startMs);
            throw ex;
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public DataOpenedResult open(OpenDataCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        long startMs = clockProviderPort.nowEpochMillis();
        String auditKeyRef = null;
        try {
            ParsedSingleEnvelope parsed = KmsEnvelopeCodec.parseSingleRecord(command.encodedCiphertext());
            auditKeyRef = parsed.keyRef().canonicalKeyPath();
            DataKeyGeneratorPort sourceProvider = resolveSourceDataKeyProvider(parsed.providerId());

            try (SecretBytes dek = sourceProvider.decryptDataKey(
                    parsed.keyRef(),
                    parsed.keyVersion(),
                    parsed.encryptedDek()
            )) {
                byte[] boundAad = KmsEnvelopeCodec.buildBoundAad(parsed.headerBytes(), auditKeyRef, command.aad());
                SecretBytes plaintext = localAeadEncryptorPort.decryptAead(dek, parsed.aeadCipherPayload(), boundAad);
                DataOpenedResult result = assembler.toOpenedResult(
                        plaintext,
                        parsed.keyRef(),
                        parsed.keyVersion(),
                        parsed.providerId()
                );
                recordAudit(OP_OPEN, auditKeyRef, result.keyVersion(), false, AuditOutcome.SUCCESS, null, startMs);
                return result;
            }
        } catch (KmsException ex) {
            recordAudit(OP_OPEN, auditKeyRef, null, false, AuditOutcome.FAILURE, ex.getErrorCode(), startMs);
            throw ex;
        } catch (RuntimeException ex) {
            recordAudit(OP_OPEN, auditKeyRef, null, false, AuditOutcome.FAILURE, KmsErrorCode.ENGINE_UNAVAILABLE, startMs);
            throw ex;
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public OutputStream wrapEncryptingStream(SealStreamCommand command, OutputStream destination) {
        Objects.requireNonNull(command, "command must not be null");
        if (destination == null) {
            throw new InvalidKmsArgumentException("destination OutputStream must not be null");
        }
        KeyRef normalizedRef = command.keyRef().withoutVersion();
        String canonicalPath = normalizedRef.canonicalKeyPath();
        long startMs = clockProviderPort.nowEpochMillis();
        try {
            // 串流大檔一律申請獨立一次性 DEK，絕不進 DEK 快取
            DataKeyGeneratedProviderResult dataKey = resolvePrimaryDataKeyProvider().generateDataKey(normalizedRef);
            try (SecretBytes dek = dataKey.plaintextDek()) {
                byte[] headerBytes = KmsEnvelopeCodec.encodeStreamHeader(
                        dataKey.providerId(),
                        normalizedRef,
                        dataKey.keyVersion(),
                        command.chunkSizeBytes(),
                        dataKey.encryptedDek()
                );
                KmsEnvelopeCodec.writeStreamHeader(destination, headerBytes);
                byte[] boundAad = KmsEnvelopeCodec.buildBoundAad(headerBytes, canonicalPath, command.aad());
                OutputStream wrapped = localAeadEncryptorPort.wrapEncryptingStream(
                        dek,
                        command.chunkSizeBytes(),
                        boundAad,
                        destination
                );
                recordAudit(OP_SEAL_STREAM, canonicalPath, dataKey.keyVersion(), false, AuditOutcome.SUCCESS, null, startMs);
                return wrapped;
            }
        } catch (IOException ex) {
            KmsEngineUnavailableException wrappedEx =
                    new KmsEngineUnavailableException("Failed to write KMS stream header", ex);
            recordAudit(OP_SEAL_STREAM, canonicalPath, null, false, AuditOutcome.FAILURE, wrappedEx.getErrorCode(), startMs);
            throw wrappedEx;
        } catch (KmsException ex) {
            recordAudit(OP_SEAL_STREAM, canonicalPath, null, false, AuditOutcome.FAILURE, ex.getErrorCode(), startMs);
            throw ex;
        } catch (RuntimeException ex) {
            recordAudit(OP_SEAL_STREAM, canonicalPath, null, false, AuditOutcome.FAILURE, KmsErrorCode.ENGINE_UNAVAILABLE, startMs);
            throw ex;
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public InputStream wrapDecryptingStream(OpenStreamCommand command, InputStream source) {
        Objects.requireNonNull(command, "command must not be null");
        if (source == null) {
            throw new InvalidKmsArgumentException("source InputStream must not be null");
        }
        long startMs = clockProviderPort.nowEpochMillis();
        String auditKeyRef = null;
        try {
            ParsedStreamHeader header = KmsEnvelopeCodec.readStreamHeader(source);
            auditKeyRef = header.keyRef().canonicalKeyPath();
            DataKeyGeneratorPort sourceProvider = resolveSourceDataKeyProvider(header.providerId());

            try (SecretBytes dek = sourceProvider.decryptDataKey(
                    header.keyRef(),
                    header.keyVersion(),
                    header.encryptedDek()
            )) {
                byte[] boundAad = KmsEnvelopeCodec.buildBoundAad(header.headerBytes(), auditKeyRef, command.aad());
                InputStream wrapped = localAeadEncryptorPort.wrapDecryptingStream(
                        dek,
                        header.chunkSizeBytes(),
                        boundAad,
                        source
                );
                recordAudit(OP_OPEN_STREAM, auditKeyRef, header.keyVersion(), false, AuditOutcome.SUCCESS, null, startMs);
                return wrapped;
            }
        } catch (IOException ex) {
            KmsEngineUnavailableException wrappedEx =
                    new KmsEngineUnavailableException("Failed to read KMS stream header", ex);
            recordAudit(OP_OPEN_STREAM, auditKeyRef, null, false, AuditOutcome.FAILURE, wrappedEx.getErrorCode(), startMs);
            throw wrappedEx;
        } catch (KmsException ex) {
            recordAudit(OP_OPEN_STREAM, auditKeyRef, null, false, AuditOutcome.FAILURE, ex.getErrorCode(), startMs);
            throw ex;
        } catch (RuntimeException ex) {
            recordAudit(OP_OPEN_STREAM, auditKeyRef, null, false, AuditOutcome.FAILURE, KmsErrorCode.ENGINE_UNAVAILABLE, startMs);
            throw ex;
        }
    }

    private DataKeyGeneratorPort resolvePrimaryDataKeyProvider() {
        return (routerPort != null) ? routerPort.requirePrimaryDataKeyProvider() : singleDataKeyGeneratorPort;
    }

    private DataKeyGeneratorPort resolveSourceDataKeyProvider(String envelopeProviderId) {
        if (routerPort != null) {
            return routerPort.requireDataKeyProvider(envelopeProviderId);
        }
        if (!singleDataKeyGeneratorPort.providerId().equals(envelopeProviderId)) {
            throw new ProviderNotFoundException(
                    "Envelope ciphertext belongs to provider '" + envelopeProviderId
                            + "', which does not match active provider '" + singleDataKeyGeneratorPort.providerId() + "'"
            );
        }
        return singleDataKeyGeneratorPort;
    }

    private String currentAuditProviderId() {
        return (routerPort != null) ? routerPort.primaryProviderId() : singleDataKeyGeneratorPort.providerId();
    }

    private void recordAudit(
            String operation,
            String keyRef,
            Integer keyVersion,
            boolean cacheHit,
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
                cacheHit,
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
