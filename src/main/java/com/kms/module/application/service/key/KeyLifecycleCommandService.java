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
     * 建立新的邏輯業務金鑰與第 1 版真實金鑰材料，並同步更新選配之金鑰目錄儲存庫。
     *
     * @param command 建立金鑰命令（含邏輯金鑰路徑、金鑰規格與初始 {@code deletionAllowed} 旗標）
     * @return {@link KeyMaterialCreatedResult}（含建立後之規格、版本 1 與 Provider 識別）
     * @throws KmsException                  若保險箱封存、金鑰已存在或規格不合法
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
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
     * 輪換指定金鑰產生遞增最新版本（{@code vN -> vN+1}），同步更新目錄並立即失效該金鑰之本地 DEK 與公鑰快取。
     *
     * <p>舊版本材料仍保留以相容歷史密文解密與驗章；呼叫端後續加密將自動切往最新版本。
     *
     * @param command 輪換金鑰命令（含目標邏輯金鑰路徑）
     * @return {@link KeyRotatedResult}（含最新與最低解密版本號，並標記 {@code cachesInvalidated = true}）
     * @throws KmsException                  若金鑰不存在、BYOK 停用輪換或保險箱封存
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
     */
    @Override
    public KeyRotatedResult rotateKey(RotateKeyCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        String canonicalPath = command.keyRef().canonicalKeyPath();
        return executeAudited(OP_ROTATE, canonicalPath, KeyRotatedResult::latestVersion, () -> {
            KeyProviderMaterialResult rotated = keyLifecycleProviderPort.rotateKey(command.keyRef());
            syncCatalog(rotated);
            // 輪換後立即失效本地 DEK 與公鑰快取，確保後續信封加密切換至新版本 KEK
            invalidateKeyCaches(canonicalPath);
            return assembler.toRotatedResult(rotated, true);
        });
    }

    /**
     * 更新金鑰最低解密版本（{@code minDecryptionVersion}）與最低加密版本（{@code minEncryptionVersion}）門檻策略，
     * 並立即失效該金鑰之本地快取，確保遭軟停用的舊版公鑰或 DEK 不會繼續於本地命中。
     *
     * @param command 版本門檻策略更新命令
     * @return {@link KeyVersionPolicyUpdatedResult}
     * @throws KmsException                  若金鑰不存在、版本門檻超出合法範圍或保險箱封存
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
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
                    // 僅異動版本門檻，deletionAllowed 傳入 null 保持原保護鎖狀態不變
                    KeyProviderMaterialResult updated = keyLifecycleProviderPort.updateKeyConfig(
                            command.keyRef(),
                            command.minDecryptionVersion(),
                            command.minEncryptionVersion(),
                            null
                    );
                    syncCatalog(updated);
                    // 立即失效該金鑰相關快取，防止已低於新門檻之舊版本繼續於本地被放行
                    invalidateKeyCaches(canonicalPath);
                    return assembler.toVersionPolicyUpdatedResult(updated, true);
                }
        );
    }

    /**
     * 更新金鑰刪除保護開關（{@code deletionAllowed}），作為不可逆清除（{@link #purgeKey}）前之高風險防護關卡。
     *
     * @param command 刪除保護開關更新命令
     * @return {@link KeyDeletionProtectionUpdatedResult}
     * @throws KmsException                  若金鑰不存在或保險箱封存
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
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
                    // 僅異動刪除保護開關，minDecryptionVersion 與 minEncryptionVersion 傳入 null 保持不變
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
     * 不可逆裁剪並抹除低於 {@code minAvailableVersion} 之歷史金鑰版本材料，同步更新目錄並清空本地快取。
     *
     * @param command 裁剪版本命令（含目標金鑰路徑與最低保留版本號）
     * @return {@link KeyVersionsTrimmedResult}
     * @throws KmsException                  若金鑰不存在、版本門檻回退／超過最新版或保險箱封存
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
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
     * 不可逆清除整把邏輯金鑰及其全部歷史版本；無論底層清除是否拋出例外，皆於 {@code finally} 強制失效本地快取。
     *
     * @param command 清除金鑰命令（須先開啟 {@code deletionAllowed = true} 且 {@code confirmPurge = true}）
     * @return {@link KeyPurgedResult}
     * @throws KmsException                  若金鑰不存在、未解除刪除保護或保險箱封存
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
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
                // Fail-Safe：不論清除是否中途失敗，皆清除本地快取避免殘留可用材料
                invalidateKeyCaches(canonicalPath);
            }
            return assembler.toPurgedResult(canonicalPath, true);
        });
    }

    /**
     * 匯入企業自有金鑰材料（BYOK）；無論匯入成功或失敗，必於 {@code finally} 強制清零輸入的 {@code rawMaterial}。
     *
     * @param command BYOK 匯入命令（含金鑰路徑、規格、原始材料敏感容器與是否允許輪換）
     * @return {@link KeyVersionImportedResult}
     * @throws KmsException                  若目標已存在非 BYOK 金鑰、規格不符、材料格式無效或保險箱封存
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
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
            // 安全不變量：BYOK 原始材料用畢立即清零，杜絕私密金鑰殘留於應用程式記憶體
            command.rawMaterial().zeroize();
        }
    }

    /**
     * 將底層引擎回傳之最新金鑰中繼資料同步寫入選配的金鑰目錄儲存庫（例如 JPA 目錄表或 No-Op 實作）。
     *
     * @param materialResult 底層引擎回傳之金鑰中繼資料載體
     */
    private void syncCatalog(KeyProviderMaterialResult materialResult) {
        keyCatalogRepositoryPort.upsert(
                assembler.toCatalogRecord(materialResult, clockProviderPort.nowEpochMillis())
        );
    }

    /**
     * 依正規化金鑰路徑前綴同步失效該金鑰所有版本的本地 DEK 快取（{@code dek:v1:}）與公鑰快取（{@code pubkey:}）。
     *
     * @param canonicalKeyPath 正規化邏輯金鑰路徑
     */
    private void invalidateKeyCaches(String canonicalKeyPath) {
        cacheCleanerPort.invalidateByPrefix("dek:v1:" + canonicalKeyPath);
        cacheCleanerPort.invalidateByPrefix("pubkey:" + canonicalKeyPath);
    }

    /**
     * 統一包覆金鑰生命週期管理操作之耗時量測、版本號抽取與 {@link AuditCategory#ADMIN_ACTIVITY} 稽核記錄。
     *
     * @param operation        操作代號（例如 {@code key.create}、{@code key.rotate}）
     * @param keyRef           正規化邏輯金鑰路徑
     * @param versionExtractor 從結果物件抽取最新／目標版本號之函式
     * @param action           實際執行之業務邏輯回呼
     * @param <T>              回傳結果型別
     * @return {@code action} 之執行結果
     */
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

    /**
     * 建構並寫入脫敏之金鑰管理活動稽核事件；當 {@code auditFailClosed = true} 且稽核寫入失敗時強制中斷操作。
     *
     * @param operation  操作代號
     * @param keyRef     正規化邏輯金鑰路徑
     * @param keyVersion 關聯之金鑰版本號（清除或失敗時可為 {@code null}）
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
