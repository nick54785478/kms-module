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
     * 使用主力對稱加密後端之最新版本金鑰加密資料，並封裝為廠商無關的 {@code kms:v1:...} 密文信封。
     *
     * <p>加密固定使用去除版本號的邏輯路徑（一律以最新金鑰版本加密），並將業務 {@link AadContext} 與
     * {@code canonicalKeyPath} 組合為確定性 AAD 位元組以防止密文跨金鑰或跨上下文替換。
     *
     * @param command 加密命令（含邏輯金鑰路徑、敏感明文容器與選填業務 AAD）
     * @return {@link DataEncryptedResult}（含標準 {@code kms:v1:...} 密文、實際加密版本號與 Provider 識別）
     * @throws KmsException                  若金鑰不存在、用途不符、版本策略阻擋或保險箱封存
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
     */
    @Override
    public DataEncryptedResult encrypt(EncryptDataCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        // 加密固定剝除版本號，強制由底層引擎採用最新有效版本執行加密
        KeyRef normalizedRef = command.keyRef().withoutVersion();
        String canonicalPath = normalizedRef.canonicalKeyPath();

        return executeAudited(OP_ENCRYPT, canonicalPath, DataEncryptedResult::keyVersion, () -> {
            byte[] aadBytes = resolveAssociatedData(command.aad(), canonicalPath);
            // 多後端模式下統一寫入主力引擎（單寫策略）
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
     * 解析 {@code kms:v1:...} 密文信封，依信封內記錄之 {@code providerId} 自動路由至原加密後端執行 AEAD 解密。
     *
     * <p>多後端模式下支援「雙讀（Dual-Read）」，即使主力後端已切換，舊後端產出的歷史密文仍可依標頭自動導回原後端解密。
     *
     * @param command 解密命令（含 {@code kms:v1:...} 密文字串與須與加密一致之業務 AAD）
     * @return {@link DataDecryptedResult}（含敏感明文容器、原加密版本號與來源 Provider 識別）
     * @throws ProviderNotFoundException     若密文歸屬的後端未註冊或不符單一後端設定
     * @throws KmsException                  若密文格式損毀、AAD／認證標籤驗證失敗或金鑰版本低於 {@code minDecryptionVersion}
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
     */
    @Override
    public DataDecryptedResult decrypt(DecryptDataCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        long startMs = clockProviderPort.nowEpochMillis();
        String auditKeyRef = null;
        try {
            // Step 1：拆解標準 kms:v1 信封取得來源 providerId、keyRef、keyVersion 與原始密文
            KmsCiphertextEnvelope envelope = KmsCiphertextEnvelope.parse(command.encodedCiphertext());
            auditKeyRef = envelope.keyRef().canonicalKeyPath();
            // Step 2：依信封標記之 providerId 路由至對應來源後端（多後端雙讀）
            SymmetricCryptoProviderPort sourceProvider = resolveSourceProvider(envelope.providerId());

            // Step 3：重建與加密時完全一致的確定性 AAD 並執行底層 AEAD 解密與完整性驗證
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
     * 將既有的 {@code kms:v1:...} 密文重加密為最新版本或遷移至新金鑰／新主力後端。
     *
     * <p>依據來源與目標狀態自動選擇最安全路徑：
     * <ul>
     *   <li><b>原生無明文 Rewrap</b>：當同後端、同金鑰且無 AAD（或底層支援原生 AAD Rewrap）時，
     *       直接由底層引擎內部升級密文版本，明文完全不經過應用程式記憶體。</li>
     *   <li><b>受控記憶體遷移（Decrypt → Encrypt）</b>：當跨金鑰、跨後端或底層不支援原生 AAD Rewrap 時，
     *       先由來源後端解密並透過 {@code try-with-resources} 管理暫存明文，重加密至目標主力後端後立即清零記憶體。</li>
     * </ul>
     *
     * @param command 重加密命令（含原密文、選填之目標金鑰路徑與業務 AAD）
     * @return {@link CiphertextRewrappedResult}（含新密文、新舊版本號、是否採原生重包與目標 Provider）
     * @throws ProviderNotFoundException     若來源密文對應的後端不可用
     * @throws KmsException                  若原密文驗證失敗、來源版本不可解密或目標金鑰不可加密
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
     */
    @Override
    public CiphertextRewrappedResult rewrap(RewrapCiphertextCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        long startMs = clockProviderPort.nowEpochMillis();
        String auditKeyRef = null;
        try {
            // Step 1：解析來源信封並決定來源後端與目標主力後端
            KmsCiphertextEnvelope envelope = KmsCiphertextEnvelope.parse(command.encodedCiphertext());
            KeyRef sourceRef = envelope.keyRef();
            auditKeyRef = sourceRef.canonicalKeyPath();
            SymmetricCryptoProviderPort sourceProvider = resolveSourceProvider(envelope.providerId());
            SymmetricCryptoProviderPort targetProvider = resolvePrimaryProvider();

            // 未指定 targetKeyRef 代表同金鑰版本升級；有指定時剝除版本號改用目標金鑰最新版
            KeyRef targetRef = (command.targetKeyRef() == null)
                    ? sourceRef
                    : command.targetKeyRef().withoutVersion();

            // Step 2：判斷是否符合「零明文出金庫」之原生 Rewrap 條件
            boolean sameProvider = sourceProvider.providerId().equals(targetProvider.providerId());
            boolean sameKey = targetRef.canonicalKeyPath().equals(sourceRef.canonicalKeyPath());
            byte[] sourceAadBytes = resolveAssociatedData(command.aad(), sourceRef.canonicalKeyPath());
            boolean canUseNativeRewrap = sameProvider && sameKey
                    && (sourceAadBytes.length == 0 || sourceProvider.supportsNativeAadRewrap());

            CiphertextRewrappedResult result;
            if (canUseNativeRewrap) {
                // 原生重包路徑：全程於底層引擎內完成，應用程式端不接觸任何明文位元組
                SymmetricRewrapProviderResult rewrapped = sourceProvider.rewrap(
                        sourceRef,
                        envelope.keyVersion(),
                        envelope.rawPayloadCopy(),
                        sourceAadBytes
                );
                result = assembler.toNativeRewrappedResult(sourceRef, envelope.keyVersion(), rewrapped);
            } else {
                // 跨金鑰／跨後端／含非原生 AAD 遷移路徑：以目標金鑰重建 AAD，並在 try-with-resources 內完成轉加密與自動清零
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

    /**
     * 將業務 {@link AadContext} 序列化為與 {@code canonicalPath} 綁定之確定性位元組陣列；若為空則回傳空陣列。
     *
     * @param aad           業務額外認證上下文
     * @param canonicalPath 正規化邏輯金鑰路徑
     * @return 確定性 AAD 位元組陣列
     */
    private byte[] resolveAssociatedData(AadContext aad, String canonicalPath) {
        return aad.isEmpty() ? new byte[0] : aad.toCanonicalBytes(canonicalPath);
    }

    /**
     * 解析目前用於寫入（加密／遷移目標）之主力對稱加密後端；多後端模式委派路由器，單一模式回傳預設後端。
     *
     * @return 主力 {@link SymmetricCryptoProviderPort}
     */
    private SymmetricCryptoProviderPort resolvePrimaryProvider() {
        return (routerPort != null) ? routerPort.requirePrimarySymmetricProvider() : singleProviderPort;
    }

    /**
     * 依密文信封內記錄之 {@code envelopeProviderId} 解析來源解密後端；單一後端模式下若識別不符則拒絕解密。
     *
     * @param envelopeProviderId 密文信封標記之原加密後端代號
     * @return 對應來源 {@link SymmetricCryptoProviderPort}
     * @throws ProviderNotFoundException 若指定後端未註冊或與單一後端設定不符
     */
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

    /**
     * 取得目前主力引擎代號供稽核紀錄標註使用。
     *
     * @return 主力 Provider 識別代號
     */
    private String currentAuditProviderId() {
        return (routerPort != null) ? routerPort.primaryProviderId() : singleProviderPort.providerId();
    }

    /**
     * 統一包覆對稱加密操作之耗時量測、結果版本抽取與 {@link AuditCategory#DATA_ACCESS} 稽核記錄。
     *
     * @param operation        操作代號
     * @param keyRef           正規化邏輯金鑰路徑
     * @param versionExtractor 從執行結果抽取實際金鑰版本號的函式
     * @param action           實際執行之商業邏輯回呼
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
     * 建構並寫入脫敏之對稱資料存取稽核事件；當 {@code auditFailClosed = true} 且稽核寫入失敗時強制中斷請求。
     *
     * @param operation  操作代號（{@code crypto.encrypt}／{@code crypto.decrypt}／{@code crypto.rewrap}）
     * @param keyRef     正規化邏輯金鑰路徑（信封解析失敗前可為 {@code null}）
     * @param keyVersion 實際使用之金鑰版本號（失敗時可為 {@code null}）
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
