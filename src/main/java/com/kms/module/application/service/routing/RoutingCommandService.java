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
     * 動態切換系統主力寫入加密後端（例如 {@code openbao -> in-memory} 或切換至 HSM 後端），
     * 切換完成後立即清空本地所有 DEK 與公鑰快取，防止後續寫入仍沿用舊後端快取材料。
     *
     * <p>切換僅影響後續「新加密（單寫）」流量，既有舊後端密文仍透過雙讀機制自動路由回原後端解密。
     *
     * @param command 主力後端切換命令（含目標已註冊 {@code targetProviderId}）
     * @return {@link PrimaryBackendSwitchedResult}（含切換前後之 Provider 代號與快取清零標記）
     * @throws KmsException                  若目標後端未註冊
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
     */
    @Override
    public PrimaryBackendSwitchedResult switchPrimaryBackend(SwitchPrimaryBackendCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        long startMs = clockProviderPort.nowEpochMillis();
        try {
            String previousProvider = routerPort.switchPrimaryProvider(command.targetProviderId());
            // 切換主力引擎後立即清空舊引擎留存於本地的 DEK 與公鑰快取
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
     * 將既有的 {@code kms:v1:...} 密文安全遷移至指定目標後端（或目前主力後端）與目標金鑰。
     *
     * <p>方法會先讀取密文二進位首個位元組自動判別格式：
     * <ul>
     *   <li>{@code 0x01}：對稱密文模式，委派 {@link #migrateSymmetric}。</li>
     *   <li>{@code 0x02}：單筆信封模式，委派 {@link #migrateEnvelope}。</li>
     * </ul>
     *
     * @param command 跨後端密文遷移命令（含來源密文、選填目標後端、選填目標金鑰路徑與業務 AAD）
     * @return {@link CiphertextMigratedResult}（含遷移後新密文、密文模式、來源／目標後端與版本資訊）
     * @throws IntegrityCheckFailedException 若密文前綴、Base64URL 或模式位元組損毀，或解密驗證失敗
     * @throws KmsException                  若來源／目標後端未註冊或目標金鑰不可用
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
     */
    @Override
    public CiphertextMigratedResult migrateCiphertext(MigrateCiphertextBackendCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        long startMs = clockProviderPort.nowEpochMillis();
        String auditKeyRef = null;
        try {
            // Step 1：自動偵測 kms:v1 密文二進位模式位元組（0x01 對稱／0x02 信封）
            byte modeByte = detectCiphertextMode(command.encodedCiphertext());
            // 若未指定目標後端，預設遷移至當前主力寫入後端
            String resolvedTargetProvider = (command.targetProviderId() == null)
                    ? routerPort.primaryProviderId()
                    : command.targetProviderId();

            // Step 2：依密文模式分派對應遷移流程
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

    /**
     * 執行對稱密文（{@code mode = 0x01}）遷移：同後端同金鑰優先走零明文原生 {@code rewrap}；
     * 跨後端或跨金鑰則於受控 {@code try-with-resources} 內解密重加密並立即清零暫存明文。
     *
     * @param command          遷移命令
     * @param targetProviderId 已解析之目標後端代號
     * @return {@link CiphertextMigratedResult}
     */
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

        // 同後端同金鑰快速路徑：零明文外洩，直接於原引擎內部升級版本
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

        // 跨後端／跨金鑰路徑：來源引擎解密 -> 目標引擎以目標 AAD 重加密 -> 自動清零暫存明文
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

    /**
     * 執行單筆信封密文（{@code mode = 0x02}）跨後端遷移：向來源後端解包舊 DEK 解密明文，
     * 再向目標後端申請全新 DEK 並重算新信封標頭與 {@code BoundAAD} 後本地重新加密；
     * 全程透過巢狀 {@code try-with-resources} 與 {@code finally} 清零舊 DEK、暫存明文與新 DEK。
     *
     * @param command          遷移命令
     * @param targetProviderId 已解析之目標後端代號
     * @return {@link CiphertextMigratedResult}
     */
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

        // 第 1 層自動清零：來源引擎解開之舊明文 DEK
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
            // 第 2 層自動清零：本地驗證舊 BoundAAD 後還原之暫存明文
            try (SecretBytes transientPlaintext = localAeadEncryptorPort.decryptAead(
                    sourceDek,
                    parsed.aeadCipherPayload(),
                    sourceBoundAad
            )) {
                // 向目標後端申請全新 DEK（不進快取），重新編碼目標信封標頭與新 BoundAAD
                DataKeyGeneratedProviderResult targetDataKey = targetProvider.generateDataKey(targetKeyRef);
                // 第 3 層自動清零：目標引擎新配發之明文 DEK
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

    /**
     * 解碼 {@code kms:v1:} 密文字串並讀取二進位負載首個位元組，以自動辨識對稱（{@code 0x01}）或信封（{@code 0x02}）模式。
     *
     * @param encodedCiphertext {@code kms:v1:...} 編碼密文
     * @return 首個模式位元組
     * @throws IntegrityCheckFailedException 若前綴缺失、Base64URL 格式無效或負載為空
     */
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

    /**
     * 將對稱遷移用 {@link AadContext} 序列化為與 {@code canonicalPath} 綁定之確定性位元組陣列。
     *
     * @param aad           業務額外認證上下文
     * @param canonicalPath 正規化邏輯金鑰路徑
     * @return 確定性 AAD 位元組陣列（無業務 AAD 時回傳空陣列）
     */
    private byte[] resolveSymmetricAad(AadContext aad, String canonicalPath) {
        return aad.isEmpty() ? new byte[0] : aad.toCanonicalBytes(canonicalPath);
    }

    /**
     * 建構並寫入路由切換（{@code ADMIN_ACTIVITY}）或跨後端密文遷移（{@code DATA_ACCESS}）稽核事件。
     *
     * @param category   稽核分類
     * @param operation  操作代號
     * @param keyRef     關聯目標識別（切換後端時為目標 providerId；遷移時為目標金鑰路徑）
     * @param keyVersion 遷移後之新金鑰版本號（切換或失敗時為 {@code null}）
     * @param outcome    執行結果（成功或失敗）
     * @param errorCode  失敗時之 KMS 錯誤碼（成功時為 {@code null}）
     * @param startMs    操作起始時間戳（毫秒）
     * @throws AuditRecordingFailedException 當 {@code auditFailClosed = true} 且稽核寫入失敗時拋出
     */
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
