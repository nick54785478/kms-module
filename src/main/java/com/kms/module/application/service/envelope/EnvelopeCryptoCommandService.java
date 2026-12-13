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
     * 執行單筆高速信封加密（結合三維安全 DEK 快取、BoundAAD 防竄改綁定與本地 AES-256-GCM 加密）。
     *
     * <p>執行流程：
     * <ol>
     *   <li>若啟用 DEK 快取，優先依三維配額（TTL／MaxMessages／MaxBytes）嘗試借用快取內現成 DEK。</li>
     *   <li>若未命中快取，向主力後端申請新 256-bit DEK；僅當訊息位元組數未超過 {@code maxBytes} 時回填快取。</li>
     *   <li>編碼信封標頭並將「完整標頭＋正規化金鑰路徑＋業務 AAD」組合成 {@code BoundAAD}，
     *       避免攻擊者抽換信封標頭或跨用戶重放密文。</li>
     *   <li>於 JVM 本地執行 AES-256-GCM 加密，並於 {@code finally}／{@code try-with-resources}
     *       立即清零明文副本與 DEK 複本，最後寫入含 {@code cacheHit} 標記之稽核事件。</li>
     * </ol>
     *
     * @param command 單筆信封加密命令（含外層 KEK 路徑、明文容器與選填業務 AAD）
     * @return {@link DataSealedResult}（含 {@code kms:v1:...} 信封密文、KEK 版本號與 {@code dekCacheHit}）
     * @throws KmsException                  若 KEK 不存在、用途不符或保險箱封存
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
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
            // Step 1：優先嘗試從三維安全快取借用現有 DEK（並同步扣除本次訊息次數與位元組配額）
            if (dekCachePolicy.enabled()) {
                Optional<DataKeyGeneratedProviderResult> cached =
                        dekCacheProviderPort.acquireForEncrypt(normalizedRef, messageBytes);
                if (cached.isPresent()) {
                    dataKey = cached.get();
                    cacheHit = true;
                }
            }
            if (dataKey == null) {
                // 快取未命中或快取停用：向主力後端申請新 DEK（含明文 DEK 與 KEK 包裹後之密文 DEK）
                dataKey = resolvePrimaryDataKeyProvider().generateDataKey(normalizedRef);
                // 僅當單筆負載未超過快取上限時回填快取，避免大負載直接耗盡配額
                if (dekCachePolicy.enabled() && messageBytes <= dekCachePolicy.maxBytes()) {
                    dekCacheProviderPort.storeForEncrypt(normalizedRef, dataKey, messageBytes);
                }
            }

            // Step 2：以 try-with-resources 確保本次加密用畢後立即清零明文 DEK 複本
            try (SecretBytes dek = dataKey.plaintextDek()) {
                byte[] headerBytes = KmsEnvelopeCodec.encodeSingleHeader(
                        dataKey.providerId(),
                        normalizedRef,
                        dataKey.keyVersion(),
                        dataKey.encryptedDek()
                );
                // 將完整信封標頭納入 BoundAAD，使標頭內任何欄位遭竄改時 AES-GCM 認證標籤皆立即失效
                byte[] boundAad = KmsEnvelopeCodec.buildBoundAad(headerBytes, canonicalPath, command.aad());
                byte[] plaintextCopy = command.plaintext().copyOut();
                byte[] aeadPayload;
                try {
                    aeadPayload = localAeadEncryptorPort.encryptAead(dek, plaintextCopy, boundAad);
                } finally {
                    // 立即覆寫清零暫存明文陣列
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
     * 執行單筆信封解密：解析 {@code kms:v1:...} 標頭、路由至來源後端解開 DEK，並以 {@code BoundAAD} 於本地驗證解密。
     *
     * <p>解密路徑不使用 DEK 快取，每次皆由來源後端驗證 KEK 狀態與版本門檻後還原明文 DEK，並於本地解密完成後立即清零 DEK。
     *
     * @param command 單筆信封解密命令（含 {@code kms:v1:...} 信封密文與須與加密一致之業務 AAD）
     * @return {@link DataOpenedResult}（含還原明文敏感容器、原 KEK 版本號與來源 Provider 識別）
     * @throws ProviderNotFoundException     若信封對應的後端未註冊或不符單一後端設定
     * @throws KmsException                  若信封損毀、KEK 不可用、BoundAAD 不符或認證標籤驗證失敗
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
     */
    @Override
    public DataOpenedResult open(OpenDataCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        long startMs = clockProviderPort.nowEpochMillis();
        String auditKeyRef = null;
        try {
            // Step 1：拆解信封標頭與本地 AEAD 密文段，依 providerId 路由至對應來源後端（多後端雙讀）
            ParsedSingleEnvelope parsed = KmsEnvelopeCodec.parseSingleRecord(command.encodedCiphertext());
            auditKeyRef = parsed.keyRef().canonicalKeyPath();
            DataKeyGeneratorPort sourceProvider = resolveSourceDataKeyProvider(parsed.providerId());

            // Step 2：請來源後端以原 KEK 版本解開 DEK；try-with-resources 保證解密完成後立刻清零 DEK
            try (SecretBytes dek = sourceProvider.decryptDataKey(
                    parsed.keyRef(),
                    parsed.keyVersion(),
                    parsed.encryptedDek()
            )) {
                // Step 3：以原標頭與呼叫端傳入之業務 AAD 重建 BoundAAD，於本地驗證完整性並還原明文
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
     * 包裝輸出串流以執行大檔案分塊串流加密（Google Tink StreamingAead）。
     *
     * <p>每份檔案固定申請一把全新一次性 DEK（絕不寫入 DEK 快取），先將自描述 {@code KMSS} 串流標頭寫入
     * {@code destination}，再以標頭＋業務 AAD 組成 {@code BoundAAD} 建立分塊加密串流，並立即清零原始 DEK 容器。
     *
     * @param command     串流加密命令（含外層 KEK 路徑、分塊大小與選填業務 AAD）
     * @param destination 接收加密輸出之目標串流（不可為 {@code null}）
     * @return 包裝完成之分塊加密 {@link OutputStream}（呼叫端寫入明文並關閉後即產出完整加密檔案）
     * @throws InvalidKmsArgumentException   若 {@code destination} 為 {@code null}
     * @throws KmsEngineUnavailableException 若寫入串流標頭發生 {@link IOException}
     * @throws KmsException                  若 KEK 不存在或保險箱封存
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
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
            // 串流大檔一律申請獨立一次性 DEK，絕不進 DEK 快取，以確保各檔案具完全獨立金鑰壽命
            DataKeyGeneratedProviderResult dataKey = resolvePrimaryDataKeyProvider().generateDataKey(normalizedRef);
            try (SecretBytes dek = dataKey.plaintextDek()) {
                // 編碼並先寫出自描述串流標頭（含 providerId、keyRef、keyVersion、chunkSize、encryptedDek）
                byte[] headerBytes = KmsEnvelopeCodec.encodeStreamHeader(
                        dataKey.providerId(),
                        normalizedRef,
                        dataKey.keyVersion(),
                        command.chunkSizeBytes(),
                        dataKey.encryptedDek()
                );
                KmsEnvelopeCodec.writeStreamHeader(destination, headerBytes);
                // 以完整串流標頭結合業務 AAD 建立 BoundAAD，防止分塊檔案標頭遭調包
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
     * 包裝輸入串流以執行大檔案邊讀邊驗章之分塊串流解密（Google Tink StreamingAead）。
     *
     * <p>先讀取並解析輸入串流前段的 {@code KMSS} 標頭，依標頭內 {@code providerId} 路由至原後端解開 DEK，
     * 重建 {@code BoundAAD} 後回傳分塊解密 {@link InputStream}；任何分塊竄改、重排或結尾截斷皆會於串流讀取時拋出完整性例外。
     *
     * @param command 串流解密命令（含須與加密一致之業務 AAD）
     * @param source  加密檔案輸入串流（不可為 {@code null}）
     * @return 包裝完成之分塊解密 {@link InputStream}
     * @throws InvalidKmsArgumentException   若 {@code source} 為 {@code null}
     * @throws ProviderNotFoundException     若標頭對應的來源後端未註冊
     * @throws KmsEngineUnavailableException 若讀取串流標頭發生 {@link IOException}
     * @throws KmsException                  若標頭格式不合法、KEK 不可用或保險箱封存
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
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
            // Step 1：讀取自描述串流標頭並路由至來源後端
            ParsedStreamHeader header = KmsEnvelopeCodec.readStreamHeader(source);
            auditKeyRef = header.keyRef().canonicalKeyPath();
            DataKeyGeneratorPort sourceProvider = resolveSourceDataKeyProvider(header.providerId());

            // Step 2：解開該檔案專屬 DEK 並初始化分塊解密串流；離開 try 區塊即清零原始 DEK 容器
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

    /**
     * 解析目前用於產生新 DEK（加密寫入）之主力 {@link DataKeyGeneratorPort}。
     *
     * @return 主力 DataKey 生成後端
     */
    private DataKeyGeneratorPort resolvePrimaryDataKeyProvider() {
        return (routerPort != null) ? routerPort.requirePrimaryDataKeyProvider() : singleDataKeyGeneratorPort;
    }

    /**
     * 依信封或串流標頭內之 {@code envelopeProviderId} 解析來源解包 DEK 後端（多後端雙讀）。
     *
     * @param envelopeProviderId 信封標頭記錄之原後端代號
     * @return 對應來源 {@link DataKeyGeneratorPort}
     * @throws ProviderNotFoundException 若來源後端未註冊或不符單一後端設定
     */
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

    /**
     * 取得目前主力引擎識別代號供稽核紀錄使用。
     *
     * @return 主力 Provider 代號
     */
    private String currentAuditProviderId() {
        return (routerPort != null) ? routerPort.primaryProviderId() : singleDataKeyGeneratorPort.providerId();
    }

    /**
     * 建構並寫入脫敏之信封／串流資料存取稽核事件（特別標記 {@code cacheHit} 以消除本地 DEK 快取稽核盲區）。
     *
     * @param operation  操作代號（{@code envelope.seal}／{@code envelope.open}／{@code envelope.sealStream}／{@code envelope.openStream}）
     * @param keyRef     正規化 KEK 金鑰路徑（標頭解析失敗前可為 {@code null}）
     * @param keyVersion KEK 版本號（失敗時可為 {@code null}）
     * @param cacheHit   是否命中本地 DEK 三維安全快取
     * @param outcome    執行結果（成功或失敗）
     * @param errorCode  失敗時之 KMS 錯誤碼（成功時為 {@code null}）
     * @param startMs    操作起始時間戳（毫秒）
     * @throws AuditRecordingFailedException 當 {@code auditFailClosed = true} 且稽核寫入失敗時拋出
     */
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
