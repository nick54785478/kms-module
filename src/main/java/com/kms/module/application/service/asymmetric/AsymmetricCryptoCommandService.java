package com.kms.module.application.service.asymmetric;

import com.kms.module.application.assembler.AsymmetricCryptoResultAssembler;
import com.kms.module.application.port.in.asymmetric.DecryptAsymmetricDataUseCase;
import com.kms.module.application.port.in.asymmetric.SignDataUseCase;
import com.kms.module.application.port.in.asymmetric.VerifySignatureUseCase;
import com.kms.module.application.port.out.asymmetric.AsymmetricCryptoProviderPort;
import com.kms.module.application.port.out.asymmetric.LocalSignatureVerifierPort;
import com.kms.module.application.port.out.asymmetric.PublicKeyCacheProviderPort;
import com.kms.module.application.port.out.audit.AuditRecorderPort;
import com.kms.module.application.port.out.clock.ClockProviderPort;
import com.kms.module.application.shared.command.asymmetric.DecryptAsymmetricDataCommand;
import com.kms.module.application.shared.command.asymmetric.SignDataCommand;
import com.kms.module.application.shared.command.asymmetric.VerifySignatureCommand;
import com.kms.module.application.shared.dto.asymmetric.AsymmetricDataDecryptedResult;
import com.kms.module.application.shared.dto.asymmetric.DataSignedResult;
import com.kms.module.application.shared.dto.asymmetric.SignatureVerifiedResult;
import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.dto.provider.AsymmetricDecryptProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricPublicKeyProviderResult;
import com.kms.module.application.shared.dto.provider.AsymmetricSignProviderResult;
import com.kms.module.application.shared.exception.AuditRecordingFailedException;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.exception.KmsErrorCode;
import com.kms.module.application.shared.exception.KmsException;
import com.kms.module.application.shared.exception.PurposeMismatchException;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * 非對稱簽章、公鑰快取高速驗章與私鑰解密應用服務（CQRS Command Service）。
 *
 * <p>實作 {@link SignDataUseCase}、{@link VerifySignatureUseCase} 與 {@link DecryptAsymmetricDataUseCase}：
 * <ul>
 *   <li>私鑰簽章與非對稱解密全程留置於底層引擎（如 OpenBao）內執行。</li>
 *   <li>驗章預設優先自本地 Caffeine 公鑰快取取出標準 X.509 公鑰並以本地 JCA 驗章，達成零網路開銷。</li>
 *   <li>強制執行用途隔離（{@code ASYMMETRIC_SIGN} vs. {@code ASYMMETRIC_DECRYPT}），並記錄 {@code DATA_ACCESS} 稽核。</li>
 * </ul>
 */
public class AsymmetricCryptoCommandService implements
        SignDataUseCase,
        VerifySignatureUseCase,
        DecryptAsymmetricDataUseCase {

    private static final String OP_SIGN = "asymmetric.sign";
    private static final String OP_VERIFY = "asymmetric.verify";
    private static final String OP_DECRYPT = "asymmetric.decrypt";

    private final AsymmetricCryptoProviderPort providerPort;
    private final PublicKeyCacheProviderPort publicKeyCachePort;
    private final LocalSignatureVerifierPort localSignatureVerifierPort;
    private final AuditRecorderPort auditRecorderPort;
    private final ClockProviderPort clockProviderPort;
    private final AsymmetricCryptoResultAssembler assembler;
    private final boolean auditFailClosed;

    /**
     * 建立非對稱加密與簽章命令應用服務。
     *
     * @param providerPort               底層非對稱引擎驅動 Port
     * @param publicKeyCachePort         本地公鑰快取 Port
     * @param localSignatureVerifierPort 本地簽章驗證器 Port
     * @param auditRecorderPort          稽核記錄 Port
     * @param clockProviderPort          時間來源 Port
     * @param assembler                  結果組裝器
     * @param auditFailClosed            是否啟用 Fail-Closed 稽核保護
     */
    public AsymmetricCryptoCommandService(
            AsymmetricCryptoProviderPort providerPort,
            PublicKeyCacheProviderPort publicKeyCachePort,
            LocalSignatureVerifierPort localSignatureVerifierPort,
            AuditRecorderPort auditRecorderPort,
            ClockProviderPort clockProviderPort,
            AsymmetricCryptoResultAssembler assembler,
            boolean auditFailClosed
    ) {
        this.providerPort = Objects.requireNonNull(providerPort, "providerPort must not be null");
        this.publicKeyCachePort = Objects.requireNonNull(publicKeyCachePort, "publicKeyCachePort must not be null");
        this.localSignatureVerifierPort = Objects.requireNonNull(localSignatureVerifierPort, "localSignatureVerifierPort must not be null");
        this.auditRecorderPort = Objects.requireNonNull(auditRecorderPort, "auditRecorderPort must not be null");
        this.clockProviderPort = Objects.requireNonNull(clockProviderPort, "clockProviderPort must not be null");
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
        this.auditFailClosed = auditFailClosed;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public DataSignedResult sign(SignDataCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        KeyRef keyRef = command.keyRef();
        String canonicalPath = keyRef.canonicalKeyPath();
        long startMs = clockProviderPort.nowEpochMillis();
        try {
            AsymmetricSignProviderResult signed = providerPort.sign(keyRef, command.data(), command.prehashed());
            DataSignedResult result = assembler.toSignedResult(keyRef, signed);
            recordAudit(OP_SIGN, canonicalPath, result.keyVersion(), false, AuditOutcome.SUCCESS, null, startMs);
            return result;
        } catch (KmsException ex) {
            recordAudit(OP_SIGN, canonicalPath, null, false, AuditOutcome.FAILURE, ex.getErrorCode(), startMs);
            throw ex;
        } catch (RuntimeException ex) {
            recordAudit(OP_SIGN, canonicalPath, null, false, AuditOutcome.FAILURE, KmsErrorCode.ENGINE_UNAVAILABLE, startMs);
            throw ex;
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public SignatureVerifiedResult verify(VerifySignatureCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        KeyRef keyRef = command.keyRef();
        String canonicalPath = keyRef.canonicalKeyPath();
        long startMs = clockProviderPort.nowEpochMillis();
        boolean cacheHit = false;
        try {
            AsymmetricPublicKeyProviderResult publicKey = null;
            if (keyRef.hasVersion()) {
                Optional<AsymmetricPublicKeyProviderResult> cached = publicKeyCachePort.get(keyRef);
                if (cached.isPresent()) {
                    publicKey = cached.get();
                    cacheHit = true;
                }
            }
            if (publicKey == null) {
                publicKey = providerPort.getPublicKey(keyRef);
                publicKeyCachePort.put(keyRef.withVersion(publicKey.keyVersion()), publicKey);
            }

            if (publicKey.purpose() != KeyPurpose.ASYMMETRIC_SIGN) {
                throw new PurposeMismatchException(
                        "Key '" + canonicalPath + "' has purpose " + publicKey.purpose()
                                + " and cannot be used for signature verification"
                );
            }
            validatePrehashedInput(publicKey.algorithm(), command.data(), command.prehashed());

            boolean valid;
            if (localSignatureVerifierPort.supportsLocalVerify(publicKey.algorithm(), command.prehashed())) {
                valid = localSignatureVerifierPort.verify(
                        publicKey.der(),
                        publicKey.algorithm(),
                        command.data(),
                        command.signature(),
                        command.prehashed()
                );
            } else {
                valid = providerPort.verifyRemote(
                        keyRef.withVersion(publicKey.keyVersion()),
                        command.data(),
                        command.signature(),
                        command.prehashed()
                );
            }

            SignatureVerifiedResult result = assembler.toVerifiedResult(keyRef, publicKey, valid, cacheHit);
            recordAudit(OP_VERIFY, canonicalPath, result.keyVersion(), cacheHit, AuditOutcome.SUCCESS, null, startMs);
            return result;
        } catch (KmsException ex) {
            recordAudit(OP_VERIFY, canonicalPath, null, cacheHit, AuditOutcome.FAILURE, ex.getErrorCode(), startMs);
            throw ex;
        } catch (RuntimeException ex) {
            recordAudit(OP_VERIFY, canonicalPath, null, cacheHit, AuditOutcome.FAILURE, KmsErrorCode.ENGINE_UNAVAILABLE, startMs);
            throw ex;
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public AsymmetricDataDecryptedResult asymmetricDecrypt(DecryptAsymmetricDataCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        KeyRef keyRef = command.keyRef();
        String canonicalPath = keyRef.canonicalKeyPath();
        long startMs = clockProviderPort.nowEpochMillis();
        try {
            AsymmetricDecryptProviderResult decrypted = providerPort.asymmetricDecrypt(keyRef, command.ciphertext());
            AsymmetricDataDecryptedResult result = assembler.toDecryptedResult(keyRef, decrypted);
            recordAudit(OP_DECRYPT, canonicalPath, result.keyVersion(), false, AuditOutcome.SUCCESS, null, startMs);
            return result;
        } catch (KmsException ex) {
            recordAudit(OP_DECRYPT, canonicalPath, null, false, AuditOutcome.FAILURE, ex.getErrorCode(), startMs);
            throw ex;
        } catch (RuntimeException ex) {
            recordAudit(OP_DECRYPT, canonicalPath, null, false, AuditOutcome.FAILURE, KmsErrorCode.ENGINE_UNAVAILABLE, startMs);
            throw ex;
        }
    }

    private void validatePrehashedInput(KeyAlgorithm algorithm, byte[] data, boolean prehashed) {
        if (!prehashed) {
            return;
        }
        if (algorithm == KeyAlgorithm.ED25519) {
            throw new InvalidKmsArgumentException("ED25519 does not support prehashed signing/verification");
        }
        if (data.length != 32) {
            throw new InvalidKmsArgumentException("Prehashed SHA-256 input must be exactly 32 bytes");
        }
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
                providerPort.providerId(),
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
