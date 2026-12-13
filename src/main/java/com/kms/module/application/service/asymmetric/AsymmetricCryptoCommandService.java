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
     * 使用非對稱簽章金鑰私鑰執行數位簽章（私鑰全程留置於底層安全引擎，不匯出至應用程式記憶體）。
     *
     * <p>成功與失敗皆會寫入 {@link AuditCategory#DATA_ACCESS} 稽核事件，絕不記錄待簽章內容或簽章位元組。
     *
     * @param command 簽章命令（含金鑰路徑、待簽章原始資料或預雜湊摘要、{@code prehashed} 旗標）
     * @return {@link DataSignedResult}（含數位簽章位元組、實際簽章版本號、演算法與 Provider 識別）
     * @throws KmsException                  若金鑰不存在、用途非 {@link KeyPurpose#ASYMMETRIC_SIGN}、版本不可用或保險箱封存
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
     */
    @Override
    public DataSignedResult sign(SignDataCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        KeyRef keyRef = command.keyRef();
        String canonicalPath = keyRef.canonicalKeyPath();
        long startMs = clockProviderPort.nowEpochMillis();
        try {
            // 委由底層安全引擎以私鑰執行簽章，確保私鑰永不離開金庫邊界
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
     * 驗證非對稱數位簽章（優先採本地公鑰快取＋JVM 本地驗章，必要時自動降級至底層引擎遠端驗章）。
     *
     * <p>執行流程如下：
     * <ol>
     *   <li><b>公鑰取得（Cache-Aside）</b>：若 {@link KeyRef} 明確帶有版本號，優先查詢本地公鑰快取；
     *       若未指定版本號或快取未命中，則向底層安全引擎拉取標準化 X.509 公鑰，並以精確版本號回填快取。</li>
     *   <li><b>用途隔離與參數檢核</b>：強制確認金鑰用途為 {@link KeyPurpose#ASYMMETRIC_SIGN}，並驗證
     *       {@code prehashed} 旗標與摘要長度是否符合該演算法規範。</li>
     *   <li><b>本地優先驗章／遠端降級</b>：若 {@link LocalSignatureVerifierPort} 支援該演算法與預雜湊模式，
     *       直接使用 X.509 DER 公鑰於本地 JVM 驗章（零遠端網路開銷）；否則降級呼叫底層引擎遠端驗章。</li>
     *   <li><b>全路徑脫敏稽核</b>：無論是否命中本地快取、或發生業務／引擎例外，皆寫入
     *       {@link AuditCategory#DATA_ACCESS} 稽核事件並標記 {@code cacheHit}，避免本地快取驗章成為稽核盲區。</li>
     * </ol>
     *
     * @param command 驗章命令（含金鑰路徑、待驗證資料／預雜湊摘要、簽章位元組與 {@code prehashed} 旗標）
     * @return {@link SignatureVerifiedResult}（含驗章布林結果、實際驗證版本號與是否命中本地公鑰快取）
     * @throws PurposeMismatchException      若目標金鑰用途非 {@link KeyPurpose#ASYMMETRIC_SIGN}
     * @throws InvalidKmsArgumentException   若 {@code prehashed} 設定不支援或摘要長度不符
     * @throws KmsException                  若金鑰不存在、版本不可用、保險箱封存或底層引擎回報業務錯誤
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
     */
    @Override
    public SignatureVerifiedResult verify(VerifySignatureCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        KeyRef keyRef = command.keyRef();
        String canonicalPath = keyRef.canonicalKeyPath();
        // 記錄開始時間供最終稽核事件計算耗時（durationMs）
        long startMs = clockProviderPort.nowEpochMillis();
        // 追蹤本次驗章是否命中本地公鑰快取，供回應欄位與稽核指標（cacheHitRatio）統計使用
        boolean cacheHit = false;
        try {
            // Step 1：取得驗章用公鑰（Cache-Aside 模式）
            // 僅當呼叫端明確指定版本號（如 keys/jwt-ed25519/versions/1）時才查詢本地快取；
            // 若省略版本號代表欲使用「最新版本」，為避免誤用舊版快取，會先向底層引擎查詢最新公鑰
            AsymmetricPublicKeyProviderResult publicKey = null;
            if (keyRef.hasVersion()) {
                Optional<AsymmetricPublicKeyProviderResult> cached = publicKeyCachePort.get(keyRef);
                if (cached.isPresent()) {
                    publicKey = cached.get();
                    cacheHit = true;
                }
            }
            if (publicKey == null) {
                // 快取未命中或未指定版本：向底層引擎（如 OpenBao）拉取標準化 X.509 公鑰
                publicKey = providerPort.getPublicKey(keyRef);
                // 一律以底層回傳的「精確版本號」作為快取鍵回填，確保後續同版本驗章直接命中快取，
                // 且在金鑰輪換、門檻調整或裁剪時可由 CacheCleanerPort 精準失效
                publicKeyCachePort.put(keyRef.withVersion(publicKey.keyVersion()), publicKey);
            }

            // Step 2：用途隔離檢核，禁止誤用非簽章金鑰（例如 ASYMMETRIC_DECRYPT 或對稱金鑰）執行驗章
            if (publicKey.purpose() != KeyPurpose.ASYMMETRIC_SIGN) {
                throw new PurposeMismatchException(
                        "Key '" + canonicalPath + "' has purpose " + publicKey.purpose()
                                + " and cannot be used for signature verification"
                );
            }
            // 檢核預雜湊輸入限制（例如 Ed25519 不支援 prehashed；SHA-256 預雜湊長度須剛好為 32 bytes）
            validatePrehashedInput(publicKey.algorithm(), command.data(), command.prehashed());

            // Step 3：執行數位簽章驗證（優先本地 JCA 高速驗章，不支援時自動降級至遠端引擎）
            boolean valid;
            if (localSignatureVerifierPort.supportsLocalVerify(publicKey.algorithm(), command.prehashed())) {
                // 本地路徑：直接使用標準 X.509 DER 公鑰於 JVM 內完成密碼學驗章，免遠端網路往返
                valid = localSignatureVerifierPort.verify(
                        publicKey.der(),
                        publicKey.algorithm(),
                        command.data(),
                        command.signature(),
                        command.prehashed()
                );
            } else {
                // 降級路徑：針對本地不支援的演算法／預雜湊組合，指定精確版本委由底層引擎遠端驗章
                valid = providerPort.verifyRemote(
                        keyRef.withVersion(publicKey.keyVersion()),
                        command.data(),
                        command.signature(),
                        command.prehashed()
                );
            }

            // Step 4：組裝驗章結果並寫入成功稽核（註：即使 valid=false 代表簽章無效，驗章流程本身仍屬正常完成）
            SignatureVerifiedResult result = assembler.toVerifiedResult(keyRef, publicKey, valid, cacheHit);
            recordAudit(OP_VERIFY, canonicalPath, result.keyVersion(), cacheHit, AuditOutcome.SUCCESS, null, startMs);
            return result;
        } catch (KmsException ex) {
            // 已知 KMS 業務／安全例外（如 KEY_VERSION_UNUSABLE、PURPOSE_MISMATCH）：保留原錯誤碼寫入失敗稽核後重拋
            recordAudit(OP_VERIFY, canonicalPath, null, cacheHit, AuditOutcome.FAILURE, ex.getErrorCode(), startMs);
            throw ex;
        } catch (RuntimeException ex) {
            // 非預期執行期異常（如底層連線中斷）：統一歸類為 ENGINE_UNAVAILABLE 寫入失敗稽核後重拋
            recordAudit(OP_VERIFY, canonicalPath, null, cacheHit, AuditOutcome.FAILURE, KmsErrorCode.ENGINE_UNAVAILABLE, startMs);
            throw ex;
        }
    }

    /**
     * 使用非對稱解密金鑰（如 {@code RSA_OAEP_2048_SHA256}）私鑰解密外部以公鑰加密之密文。
     *
     * <p>私鑰全程留置於底層安全引擎執行解密；成功與失敗皆會寫入 {@link AuditCategory#DATA_ACCESS}
     * 稽核事件，絕不記錄任何密文或還原明文。
     *
     * @param command 非對稱解密命令（含解密金鑰路徑與密文位元組）
     * @return {@link AsymmetricDataDecryptedResult}（含以安全容器封裝之還原明文、版本號與演算法）
     * @throws KmsException                  若金鑰不存在、用途非 {@link KeyPurpose#ASYMMETRIC_DECRYPT}、密文損毀或保險箱封存
     * @throws AuditRecordingFailedException 若啟用 Fail-Closed 且稽核記錄寫入失敗
     */
    @Override
    public AsymmetricDataDecryptedResult asymmetricDecrypt(DecryptAsymmetricDataCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        KeyRef keyRef = command.keyRef();
        String canonicalPath = keyRef.canonicalKeyPath();
        long startMs = clockProviderPort.nowEpochMillis();
        try {
            // 委由底層安全引擎以私鑰解密，還原後由上層呼叫端負責使用完畢立即清零明文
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

    /**
     * 檢核預雜湊（Prehashed）輸入參數是否符合對應非對稱簽章演算法規範。
     *
     * @param algorithm 目標非對稱演算法
     * @param data      待驗證原始資料或預雜湊摘要
     * @param prehashed 是否為預雜湊模式
     * @throws InvalidKmsArgumentException 若對 {@link KeyAlgorithm#ED25519} 啟用預雜湊，或預雜湊摘要長度不為 32 bytes
     */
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

    /**
     * 建構並寫入脫敏之 {@link AuditCategory#DATA_ACCESS} 稽核事件；若啟用 {@code auditFailClosed}
     * 且稽核寫入失敗，將強制拋出 {@link AuditRecordingFailedException} 中斷請求。
     *
     * @param operation  操作代號（{@code asymmetric.sign}／{@code asymmetric.verify}／{@code asymmetric.decrypt}）
     * @param keyRef     正規化邏輯金鑰路徑
     * @param keyVersion 實際使用之金鑰版本號（失敗時可為 {@code null}）
     * @param cacheHit   是否命中本地公鑰快取
     * @param outcome    執行結果（成功或失敗）
     * @param errorCode  失敗時之 KMS 錯誤碼（成功時為 {@code null}）
     * @param startMs    操作起始時間戳（毫秒）
     * @throws AuditRecordingFailedException 當 {@code auditFailClosed = true} 且稽核寫入發生異常時拋出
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
