package com.kms.module.application.service.key;

import com.kms.module.application.assembler.KeyLifecycleResultAssembler;
import com.kms.module.application.port.in.key.CreateKeyMaterialUseCase;
import com.kms.module.application.port.in.key.ImportKeyVersionUseCase;
import com.kms.module.application.port.in.key.PurgeKeyUseCase;
import com.kms.module.application.port.in.key.RotateKeyUseCase;
import com.kms.module.application.port.in.key.TrimKeyVersionsUseCase;
import com.kms.module.application.port.in.key.UpdateKeyDeletionProtectionUseCase;
import com.kms.module.application.port.in.key.UpdateKeyVersionPolicyUseCase;
import com.kms.module.application.port.out.audit.AuditRecorderPort;
import com.kms.module.application.port.out.cache.CacheCleanerPort;
import com.kms.module.application.port.out.clock.ClockProviderPort;
import com.kms.module.application.port.out.key.KeyCatalogRepositoryPort;
import com.kms.module.application.port.out.key.KeyLifecycleProviderPort;
import com.kms.module.application.shared.command.key.CreateKeyMaterialCommand;
import com.kms.module.application.shared.command.key.ImportKeyVersionCommand;
import com.kms.module.application.shared.command.key.PurgeKeyCommand;
import com.kms.module.application.shared.command.key.RotateKeyCommand;
import com.kms.module.application.shared.command.key.TrimKeyVersionsCommand;
import com.kms.module.application.shared.command.key.UpdateKeyDeletionProtectionCommand;
import com.kms.module.application.shared.command.key.UpdateKeyVersionPolicyCommand;
import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.dto.key.KeyDeletionProtectionUpdatedResult;
import com.kms.module.application.shared.dto.key.KeyMaterialCreatedResult;
import com.kms.module.application.shared.dto.key.KeyPurgedResult;
import com.kms.module.application.shared.dto.key.KeyRotatedResult;
import com.kms.module.application.shared.dto.key.KeyVersionImportedResult;
import com.kms.module.application.shared.dto.key.KeyVersionPolicyUpdatedResult;
import com.kms.module.application.shared.dto.key.KeyVersionsTrimmedResult;
import com.kms.module.application.shared.dto.provider.KeyProviderMaterialResult;
import com.kms.module.application.shared.exception.AuditRecordingFailedException;
import com.kms.module.application.shared.exception.KmsErrorCode;
import com.kms.module.application.shared.exception.KmsException;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * 金鑰生命週期命令應用服務（CQRS Command Service）。
 *
 * <p>實作模組 02 全部 7 個寫入型 UseCase（建鑰、輪換、版本門檻策略、刪除保護開關、裁剪舊版、清除與 BYOK 匯入），
 * 並強制落實三項安全護欄：
 * <ul>
 *   <li>狀態變更或輪換時同步透過 {@link CacheCleanerPort#invalidateByPrefix(String)} 清零相關快取。</li>
 *   <li>BYOK 匯入無論成功或失敗，必於 {@code finally} 清零輸入之 {@code SecretBytes}。</li>
 *   <li>所有操作統一寫入脫敏之 {@link AuditCategory#ADMIN_ACTIVITY} 稽核紀錄，支援 Fail-Closed 模式。</li>
 * </ul>
 */
public class KeyLifecycleCommandService implements
        CreateKeyMaterialUseCase,
        RotateKeyUseCase,
        UpdateKeyVersionPolicyUseCase,
        UpdateKeyDeletionProtectionUseCase,
        TrimKeyVersionsUseCase,
        PurgeKeyUseCase,
        ImportKeyVersionUseCase {

    private static final String OP_CREATE = "key.create";
    private static final String OP_ROTATE = "key.rotate";
    private static final String OP_UPDATE_VERSION_POLICY = "key.updateVersionPolicy";
    private static final String OP_UPDATE_DELETION_PROTECTION = "key.updateDeletionProtection";
    private static final String OP_TRIM = "key.trimVersions";
    private static final String OP_PURGE = "key.purge";
    private static final String OP_IMPORT = "key.importVersion";

    private final KeyLifecycleProviderPort keyLifecycleProviderPort;
    private final KeyCatalogRepositoryPort keyCatalogRepositoryPort;
    private final CacheCleanerPort cacheCleanerPort;
    private final AuditRecorderPort auditRecorderPort;
    private final ClockProviderPort clockProviderPort;
    private final KeyLifecycleResultAssembler assembler;
    private final boolean auditFailClosed;

    /**
     * 建立金鑰生命週期命令應用服務。
     *
     * @param keyLifecycleProviderPort 底層金鑰生命週期驅動 Port
     * @param keyCatalogRepositoryPort 選配金鑰目錄儲存庫 Port
     * @param cacheCleanerPort         本地安全快取清理 Port
     * @param auditRecorderPort        稽核記錄 Port
     * @param clockProviderPort        時間來源 Port
     * @param assembler                結果組裝器
     * @param auditFailClosed          是否啟用 Fail-Closed 稽核保護
     */
    public KeyLifecycleCommandService(
            KeyLifecycleProviderPort keyLifecycleProviderPort,
            KeyCatalogRepositoryPort keyCatalogRepositoryPort,
            CacheCleanerPort cacheCleanerPort,
            AuditRecorderPort auditRecorderPort,
            ClockProviderPort clockProviderPort,
            KeyLifecycleResultAssembler assembler,
            boolean auditFailClosed
    ) {
        this.keyLifecycleProviderPort = Objects.requireNonNull(keyLifecycleProviderPort, "keyLifecycleProviderPort must not be null");
        this.keyCatalogRepositoryPort = Objects.requireNonNull(keyCatalogRepositoryPort, "keyCatalogRepositoryPort must not be null");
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
    public KeyMaterialCreatedResult createKey(CreateKeyMaterialCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        String canonicalPath = command.keyRef().canonicalKeyPath();
        return executeAudited(OP_CREATE, canonicalPath, KeyMaterialCreatedResult::latestVersion, () -> {
            KeyProviderMaterialResult created = keyLifecycleProviderPort.createKey(
                    command.keyRef(),
                    command.spec(),
                    command.deletionAllowed()
            );
            syncCatalog(created);
            return assembler.toCreatedResult(created);
        });
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyRotatedResult rotateKey(RotateKeyCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        String canonicalPath = command.keyRef().canonicalKeyPath();
        return executeAudited(OP_ROTATE, canonicalPath, KeyRotatedResult::latestVersion, () -> {
            KeyProviderMaterialResult rotated = keyLifecycleProviderPort.rotateKey(command.keyRef());
            syncCatalog(rotated);
            invalidateKeyCaches(canonicalPath);
            return assembler.toRotatedResult(rotated, true);
        });
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyVersionPolicyUpdatedResult updateKeyVersionPolicy(UpdateKeyVersionPolicyCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        String canonicalPath = command.keyRef().canonicalKeyPath();
        return executeAudited(
                OP_UPDATE_VERSION_POLICY,
                canonicalPath,
                KeyVersionPolicyUpdatedResult::latestVersion,
                () -> {
                    KeyProviderMaterialResult updated = keyLifecycleProviderPort.updateKeyConfig(
                            command.keyRef(),
                            command.minDecryptionVersion(),
                            command.minEncryptionVersion(),
                            null
                    );
                    syncCatalog(updated);
                    invalidateKeyCaches(canonicalPath);
                    return assembler.toVersionPolicyUpdatedResult(updated, true);
                }
        );
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyDeletionProtectionUpdatedResult updateKeyDeletionProtection(UpdateKeyDeletionProtectionCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        String canonicalPath = command.keyRef().canonicalKeyPath();
        return executeAudited(
                OP_UPDATE_DELETION_PROTECTION,
                canonicalPath,
                KeyDeletionProtectionUpdatedResult::latestVersion,
                () -> {
                    KeyProviderMaterialResult updated = keyLifecycleProviderPort.updateKeyConfig(
                            command.keyRef(),
                            null,
                            null,
                            command.deletionAllowed()
                    );
                    syncCatalog(updated);
                    invalidateKeyCaches(canonicalPath);
                    return assembler.toDeletionProtectionUpdatedResult(updated, true);
                }
        );
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyVersionsTrimmedResult trimKeyVersions(TrimKeyVersionsCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        String canonicalPath = command.keyRef().canonicalKeyPath();
        return executeAudited(OP_TRIM, canonicalPath, KeyVersionsTrimmedResult::latestVersion, () -> {
            KeyProviderMaterialResult trimmed = keyLifecycleProviderPort.trimOlderVersions(
                    command.keyRef(),
                    command.minAvailableVersion()
            );
            syncCatalog(trimmed);
            invalidateKeyCaches(canonicalPath);
            return assembler.toTrimmedResult(trimmed, true);
        });
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyPurgedResult purgeKey(PurgeKeyCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        String canonicalPath = command.keyRef().canonicalKeyPath();
        return executeAudited(OP_PURGE, canonicalPath, r -> null, () -> {
            try {
                keyLifecycleProviderPort.purgeKey(command.keyRef());
                keyCatalogRepositoryPort.deleteByKeyRef(canonicalPath);
            } finally {
                invalidateKeyCaches(canonicalPath);
            }
            return assembler.toPurgedResult(canonicalPath, true);
        });
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyVersionImportedResult importKeyVersion(ImportKeyVersionCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        String canonicalPath = command.keyRef().canonicalKeyPath();
        try {
            return executeAudited(OP_IMPORT, canonicalPath, KeyVersionImportedResult::importedVersion, () -> {
                KeyProviderMaterialResult imported = keyLifecycleProviderPort.importKeyVersion(
                        command.keyRef(),
                        command.spec(),
                        command.rawMaterial(),
                        command.allowRotation()
                );
                syncCatalog(imported);
                invalidateKeyCaches(canonicalPath);
                return assembler.toImportedResult(imported, true);
            });
        } finally {
            command.rawMaterial().zeroize();
        }
    }

    private void syncCatalog(KeyProviderMaterialResult materialResult) {
        keyCatalogRepositoryPort.upsert(
                assembler.toCatalogRecord(materialResult, clockProviderPort.nowEpochMillis())
        );
    }

    private void invalidateKeyCaches(String canonicalKeyPath) {
        cacheCleanerPort.invalidateByPrefix("dek:v1:" + canonicalKeyPath);
        cacheCleanerPort.invalidateByPrefix("pubkey:" + canonicalKeyPath);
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
                AuditCategory.ADMIN_ACTIVITY,
                operation,
                keyRef,
                keyVersion,
                keyLifecycleProviderPort.providerId(),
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
