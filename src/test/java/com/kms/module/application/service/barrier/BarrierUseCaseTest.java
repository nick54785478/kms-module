package com.kms.module.application.service.barrier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.kms.module.application.assembler.BarrierResultAssembler;
import com.kms.module.application.port.out.audit.AuditTrailRepositoryPort;
import com.kms.module.application.service.audit.AuditCommandService;
import com.kms.module.application.shared.command.audit.RecordAuditEventCommand;
import com.kms.module.application.shared.command.barrier.InitializeBarrierCommand;
import com.kms.module.application.shared.command.barrier.RekeyBarrierCommand;
import com.kms.module.application.shared.command.barrier.SealBarrierCommand;
import com.kms.module.application.shared.command.barrier.UnsealBarrierCommand;
import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.dto.barrier.BarrierInitializedResult;
import com.kms.module.application.shared.dto.barrier.BarrierRekeyedResult;
import com.kms.module.application.shared.dto.barrier.BarrierSealedResult;
import com.kms.module.application.shared.dto.barrier.BarrierStatus;
import com.kms.module.application.shared.dto.barrier.BarrierUnsealedResult;
import com.kms.module.application.shared.exception.AuditRecordingFailedException;
import com.kms.module.application.shared.exception.BarrierAlreadyInitializedException;
import com.kms.module.application.shared.exception.BarrierNotInitializedException;
import com.kms.module.application.shared.exception.BarrierSealedException;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.exception.InvalidUnsealCredentialException;
import com.kms.module.application.shared.exception.KmsErrorCode;
import com.kms.module.application.port.in.barrier.GetBarrierStatusUseCase;
import com.kms.module.application.port.in.barrier.InitializeBarrierUseCase;
import com.kms.module.application.port.in.barrier.RekeyBarrierUseCase;
import com.kms.module.application.port.in.barrier.SealBarrierUseCase;
import com.kms.module.application.port.in.barrier.UnsealBarrierUseCase;
import com.kms.module.application.shared.query.barrier.GetBarrierStatusQuery;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.application.shared.view.barrier.BarrierStatusGottenView;
import com.kms.module.infrastructure.adapter.cache.CaffeineCacheCleanerAdapter;
import com.kms.module.infrastructure.adapter.barrier.InMemoryBarrierProviderAdapter;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

/**
 * 模組 01（金鑰保險箱與解封管理）全部 5 個 UseCase 之 BDD 單元測試。
 */
class BarrierUseCaseTest {

    private InMemoryBarrierStore barrierStore;
    private ZeroizingCaffeineCache caffeineCache;
    private List<RecordAuditEventCommand> recordedAudits;
    private AtomicLong fakeClockMs;

    private InitializeBarrierUseCase initializeBarrierUseCase;
    private UnsealBarrierUseCase unsealBarrierUseCase;
    private SealBarrierUseCase sealBarrierUseCase;
    private RekeyBarrierUseCase rekeyBarrierUseCase;
    private GetBarrierStatusUseCase getBarrierStatusUseCase;

    @BeforeEach
    void setUp() {
        barrierStore = new InMemoryBarrierStore();
        caffeineCache = new ZeroizingCaffeineCache(128, Duration.ofMinutes(5));
        recordedAudits = new ArrayList<>();
        fakeClockMs = new AtomicLong(1_700_000_000_000L);

        InMemoryBarrierProviderAdapter providerAdapter = new InMemoryBarrierProviderAdapter(barrierStore);
        CaffeineCacheCleanerAdapter cacheCleanerAdapter = new CaffeineCacheCleanerAdapter(caffeineCache);
        BarrierResultAssembler assembler = new BarrierResultAssembler();

        BarrierCommandService commandService = new BarrierCommandService(
                providerAdapter,
                cacheCleanerAdapter,
                recordedAudits::add,
                fakeClockMs::get,
                assembler
        );
        BarrierQueryService queryService = new BarrierQueryService(providerAdapter, assembler);

        this.initializeBarrierUseCase = commandService;
        this.unsealBarrierUseCase = commandService;
        this.sealBarrierUseCase = commandService;
        this.rekeyBarrierUseCase = commandService;
        this.getBarrierStatusUseCase = queryService;
    }

    /**
     * Feature: 查詢金鑰保險箱狀態 (GetBarrierStatusUseCase)
     * Scenario: 全新未初始化的保險箱查詢狀態
     *   Given 一個剛建立且尚未初始化的保險箱
     *   When 呼叫 GetBarrierStatusUseCase 查詢狀態
     *   Then 回傳狀態應為 UNINITIALIZED
     *   And initialized 應為 false 且 sealed 應為 true
     */
    @Test
    void shouldReturnUninitializedStatusBeforeInitialization() {
        BarrierStatusGottenView result = getBarrierStatusUseCase.getStatus(GetBarrierStatusQuery.current());

        assertThat(result.status()).isEqualTo(BarrierStatus.UNINITIALIZED);
        assertThat(result.initialized()).isFalse();
        assertThat(result.sealed()).isTrue();
        assertThat(result.progress()).isZero();
    }

    /**
     * Feature: 初始化金鑰保險箱 (InitializeBarrierUseCase)
     * Scenario: 首次以 5 份分片、門檻 3 份初始化保險箱並防止重複初始化
     *   Given 一個尚未初始化的保險箱
     *   When 呼叫 InitializeBarrierUseCase(5, 3)
     *   Then 應成功回傳 5 份不重複的解封分片與 1 份初始 Root Token
     *   And 保險箱預設進入 SEALED 狀態並寫入一筆 ADMIN_ACTIVITY 成功稽核紀錄
     *   And 再次呼叫 InitializeBarrierUseCase 必拋出 BarrierAlreadyInitializedException
     */
    @Test
    void shouldInitializeBarrierOnceAndRejectDuplicateInitialization() {
        BarrierInitializedResult initResult = initializeBarrierUseCase.initialize(new InitializeBarrierCommand(5, 3));

        assertThat(initResult.status()).isEqualTo(BarrierStatus.SEALED);
        assertThat(initResult.unsealShares()).hasSize(5);
        assertThat(initResult.initialRootToken().length()).isGreaterThan(0);

        BarrierStatusGottenView status = getBarrierStatusUseCase.getStatus(GetBarrierStatusQuery.current());
        assertThat(status.initialized()).isTrue();
        assertThat(status.sealed()).isTrue();
        assertThat(status.totalShares()).isEqualTo(5);
        assertThat(status.threshold()).isEqualTo(3);

        assertThat(recordedAudits).hasSize(1);
        assertThat(recordedAudits.getFirst().category()).isEqualTo(AuditCategory.ADMIN_ACTIVITY);
        assertThat(recordedAudits.getFirst().operation()).isEqualTo("barrier.initialize");
        assertThat(recordedAudits.getFirst().outcome()).isEqualTo(AuditOutcome.SUCCESS);

        assertThatThrownBy(() -> initializeBarrierUseCase.initialize(new InitializeBarrierCommand(5, 3)))
                .isInstanceOf(BarrierAlreadyInitializedException.class)
                .extracting("errorCode")
                .isEqualTo(KmsErrorCode.BARRIER_ALREADY_INITIALIZED);
    }

    /**
     * Feature: 初始化金鑰保險箱參數檢核 (InitializeBarrierUseCase)
     * Scenario: 傳入不合法的分片數或門檻數
     *   Given 門檻數大於分片總數或分片總數為 0
     *   When 建構 InitializeBarrierCommand
     *   Then 立即拋出 InvalidKmsArgumentException
     */
    @Test
    void shouldRejectInvalidInitializeBarrierCommandParameters() {
        assertThatThrownBy(() -> new InitializeBarrierCommand(0, 1))
                .isInstanceOf(InvalidKmsArgumentException.class);
        assertThatThrownBy(() -> new InitializeBarrierCommand(3, 4))
                .isInstanceOf(InvalidKmsArgumentException.class);
    }

    /**
     * Feature: Shamir 分片解封保險箱 (UnsealBarrierUseCase)
     * Scenario: 依序提交 3 份合法分片完成 3-of-5 解封，且重複分片不計數並於執行後清零輸入分片
     *   Given 一個以 (5, 3) 初始化完成並處於 SEALED 的保險箱
     *   When 提交第 1 份分片、重複提交第 1 份分片、提交第 2 份分片、最後提交第 3 份分片
     *   Then 第 1 份與重複第 1 份後進度均為 1，第 2 份後進度為 2 且仍處於 SEALED
     *   And 第 3 份提交後狀態轉為 UNSEALED 且進度歸零
     *   And 每次提交之輸入 SecretBytes 在呼叫完成後皆已自動清零
     */
    @Test
    void shouldUnsealProgressivelyIgnoreDuplicatesAndZeroizeInputShares() {
        BarrierInitializedResult init = initializeBarrierUseCase.initialize(new InitializeBarrierCommand(5, 3));
        List<SecretBytes> shares = init.unsealShares();

        SecretBytes share0CopyA = SecretBytes.fromBytes(shares.get(0).copyOut());
        BarrierUnsealedResult step1 = unsealBarrierUseCase.unseal(new UnsealBarrierCommand(share0CopyA));
        assertThat(step1.status()).isEqualTo(BarrierStatus.SEALED);
        assertThat(step1.progress()).isEqualTo(1);
        assertThat(share0CopyA.isZeroized()).isTrue();

        SecretBytes share0CopyB = SecretBytes.fromBytes(shares.get(0).copyOut());
        BarrierUnsealedResult duplicateStep = unsealBarrierUseCase.unseal(new UnsealBarrierCommand(share0CopyB));
        assertThat(duplicateStep.status()).isEqualTo(BarrierStatus.SEALED);
        assertThat(duplicateStep.progress()).isEqualTo(1);
        assertThat(share0CopyB.isZeroized()).isTrue();

        SecretBytes share1 = SecretBytes.fromBytes(shares.get(1).copyOut());
        BarrierUnsealedResult step2 = unsealBarrierUseCase.unseal(new UnsealBarrierCommand(share1));
        assertThat(step2.status()).isEqualTo(BarrierStatus.SEALED);
        assertThat(step2.progress()).isEqualTo(2);
        assertThat(share1.isZeroized()).isTrue();

        SecretBytes share2 = SecretBytes.fromBytes(shares.get(2).copyOut());
        BarrierUnsealedResult step3 = unsealBarrierUseCase.unseal(new UnsealBarrierCommand(share2));
        assertThat(step3.status()).isEqualTo(BarrierStatus.UNSEALED);
        assertThat(step3.progress()).isZero();
        assertThat(share2.isZeroized()).isTrue();
    }

    /**
     * Feature: Shamir 分片解封保險箱 (UnsealBarrierUseCase)
     * Scenario: 解封過程中混入偽造分片應拋錯、重置進度並清零輸入憑證
     *   Given 一個已提交 1 份合法分片、處於 SEALED 的保險箱
     *   When 提交 1 份錯誤的偽造分片
     *   Then 拋出 InvalidUnsealCredentialException (INTEGRITY_CHECK_FAILED)
     *   And 解封進度被安全重置為 0
     *   And 傳入之錯誤分片 SecretBytes 亦被清零
     */
    @Test
    void shouldResetUnsealProgressAndZeroizeInputWhenInvalidShareProvided() {
        BarrierInitializedResult init = initializeBarrierUseCase.initialize(new InitializeBarrierCommand(5, 3));
        unsealBarrierUseCase.unseal(new UnsealBarrierCommand(SecretBytes.fromBytes(init.unsealShares().get(0).copyOut())));

        SecretBytes forgedShare = SecretBytes.fromUtf8("forged-invalid-share-value");
        assertThatThrownBy(() -> unsealBarrierUseCase.unseal(new UnsealBarrierCommand(forgedShare)))
                .isInstanceOf(InvalidUnsealCredentialException.class)
                .extracting("errorCode")
                .isEqualTo(KmsErrorCode.INTEGRITY_CHECK_FAILED);

        assertThat(forgedShare.isZeroized()).isTrue();
        BarrierStatusGottenView status = getBarrierStatusUseCase.getStatus(GetBarrierStatusQuery.current());
        assertThat(status.status()).isEqualTo(BarrierStatus.SEALED);
        assertThat(status.progress()).isZero();
    }

    /**
     * Feature: 封存金鑰保險箱與聯動清零快取 (SealBarrierUseCase)
     * Scenario: 執行緊急封存時同步清零記憶體 Root Key 與 Caffeine 中快取之明文 DEK
     *   Given 一個處於 UNSEALED 狀態的保險箱，且 Caffeine 快取中存放有一把明文 DEK
     *   When 呼叫 SealBarrierUseCase 執行封存
     *   Then 保險箱狀態轉為 SEALED 且 cachesCleared 為 true
     *   And 記憶體中的 Root Key 指紋清空
     *   And Caffeine 快取清空且該明文 DEK 的 SecretBytes 已被自動清零
     */
    @Test
    void shouldSealBarrierAndCascadeZeroizeCachedDeks() {
        BarrierInitializedResult init = initializeBarrierUseCase.initialize(new InitializeBarrierCommand(3, 2));
        unsealBarrierUseCase.unseal(new UnsealBarrierCommand(SecretBytes.fromBytes(init.unsealShares().get(0).copyOut())));
        unsealBarrierUseCase.unseal(new UnsealBarrierCommand(SecretBytes.fromBytes(init.unsealShares().get(1).copyOut())));

        SecretBytes cachedDek = SecretBytes.fromUtf8("cached-plaintext-dek-32-bytes!!!");
        caffeineCache.put("dek:v1:keys/user-pii:AES_256_GCM", cachedDek::zeroize);
        assertThat(caffeineCache.estimatedSize()).isEqualTo(1);
        assertThat(barrierStore.activeRootKeyFingerprint()).isNotNull();

        BarrierSealedResult sealedResult = sealBarrierUseCase.seal(SealBarrierCommand.now());

        assertThat(sealedResult.status()).isEqualTo(BarrierStatus.SEALED);
        assertThat(sealedResult.cachesCleared()).isTrue();
        assertThat(barrierStore.activeRootKeyFingerprint()).isNull();
        assertThat(caffeineCache.estimatedSize()).isZero();
        assertThat(cachedDek.isZeroized()).isTrue();
    }

    /**
     * Feature: 封存與解封前置狀態防護 (SealBarrierUseCase / UnsealBarrierUseCase)
     * Scenario: 尚未初始化時執行解封或封存必拋出 BarrierNotInitializedException
     *   Given 一個尚未初始化的保險箱
     *   When 呼叫 UnsealBarrierUseCase 或 SealBarrierUseCase
     *   Then 皆拋出 BarrierNotInitializedException
     */
    @Test
    void shouldRejectUnsealAndSealWhenBarrierIsUninitialized() {
        assertThatThrownBy(() -> unsealBarrierUseCase.unseal(new UnsealBarrierCommand(SecretBytes.fromUtf8("share"))))
                .isInstanceOf(BarrierNotInitializedException.class);
        assertThatThrownBy(() -> sealBarrierUseCase.seal(SealBarrierCommand.now()))
                .isInstanceOf(BarrierNotInitializedException.class);
    }

    /**
     * Feature: 更換保險箱解封分片 (RekeyBarrierUseCase)
     * Scenario: 於已解封狀態更換分片後舊分片失效、新分片可解封且底層 Root Key 維持不變
     *   Given 一個已完成 (5, 3) 初始化並成功解封的保險箱
     *   When 呼叫 RekeyBarrierUseCase(3, 2) 更換為新分片，接著執行封存
     *   Then 嘗試以舊分片解封必拋出 InvalidUnsealCredentialException
     *   And 使用新分片中的任意 2 份可成功重新解封
     *   And 重新解封後之 Root Key 指紋與 Rekey 前完全一致（不影響既有業務金鑰）
     */
    @Test
    void shouldRekeyPreserveRootKeyInvalidateOldSharesAndAcceptNewShares() {
        BarrierInitializedResult init = initializeBarrierUseCase.initialize(new InitializeBarrierCommand(5, 3));
        List<SecretBytes> oldShares = init.unsealShares();
        for (int i = 0; i < 3; i++) {
            unsealBarrierUseCase.unseal(new UnsealBarrierCommand(SecretBytes.fromBytes(oldShares.get(i).copyOut())));
        }
        String rootKeyBeforeRekey = barrierStore.activeRootKeyFingerprint();

        BarrierRekeyedResult rekeyed = rekeyBarrierUseCase.rekey(new RekeyBarrierCommand(3, 2));
        assertThat(rekeyed.status()).isEqualTo(BarrierStatus.UNSEALED);
        assertThat(rekeyed.newUnsealShares()).hasSize(3);
        assertThat(rekeyed.threshold()).isEqualTo(2);
        assertThat(rekeyed.totalShares()).isEqualTo(3);

        sealBarrierUseCase.seal(SealBarrierCommand.now());

        assertThatThrownBy(() -> unsealBarrierUseCase.unseal(
                new UnsealBarrierCommand(SecretBytes.fromBytes(oldShares.get(0).copyOut()))
        )).isInstanceOf(InvalidUnsealCredentialException.class);

        unsealBarrierUseCase.unseal(new UnsealBarrierCommand(SecretBytes.fromBytes(rekeyed.newUnsealShares().get(0).copyOut())));
        BarrierUnsealedResult unsealed = unsealBarrierUseCase.unseal(
                new UnsealBarrierCommand(SecretBytes.fromBytes(rekeyed.newUnsealShares().get(2).copyOut()))
        );

        assertThat(unsealed.status()).isEqualTo(BarrierStatus.UNSEALED);
        assertThat(barrierStore.activeRootKeyFingerprint()).isEqualTo(rootKeyBeforeRekey);
    }

    /**
     * Feature: 更換保險箱解封分片 (RekeyBarrierUseCase)
     * Scenario: 於封存狀態呼叫 Rekey 必遭拒絕
     *   Given 一個已初始化但處於 SEALED 狀態的保險箱
     *   When 呼叫 RekeyBarrierUseCase
     *   Then 拋出 BarrierSealedException
     */
    @Test
    void shouldRejectRekeyWhenBarrierIsSealed() {
        initializeBarrierUseCase.initialize(new InitializeBarrierCommand(3, 2));

        assertThatThrownBy(() -> rekeyBarrierUseCase.rekey(new RekeyBarrierCommand(3, 2)))
                .isInstanceOf(BarrierSealedException.class)
                .extracting("errorCode")
                .isEqualTo(KmsErrorCode.BARRIER_SEALED);
    }

    /**
     * Feature: Fail-Closed 稽核安全保護
     * Scenario: 啟用 auditFailClosed 且稽核記錄器發生例外時強制中斷操作
     *   Given 一個啟用 auditFailClosed = true 且 AuditTrailRepositoryPort 會拋出異常的 AuditCommandService 搭配 BarrierCommandService
     *   When 執行 InitializeBarrierUseCase
     *   Then 拋出 AuditRecordingFailedException (AUDIT_HOOK_FAILED)
     */
    @Test
    void shouldThrowAuditRecordingFailedExceptionWhenFailClosedAuditFails() {
        AuditTrailRepositoryPort failingRepo = Mockito.mock(AuditTrailRepositoryPort.class);
        Mockito.when(failingRepo.append(Mockito.any())).thenThrow(new IllegalStateException("audit disk full"));
        AuditCommandService strictAuditService = new AuditCommandService(
                failingRepo,
                event -> {
                },
                fakeClockMs::get,
                true
        );
        BarrierCommandService failClosedService = new BarrierCommandService(
                new InMemoryBarrierProviderAdapter(new InMemoryBarrierStore()),
                new CaffeineCacheCleanerAdapter(caffeineCache),
                strictAuditService,
                fakeClockMs::get,
                new BarrierResultAssembler()
        );

        assertThatThrownBy(() -> failClosedService.initialize(new InitializeBarrierCommand(3, 2)))
                .isInstanceOf(AuditRecordingFailedException.class)
                .extracting("errorCode")
                .isEqualTo(KmsErrorCode.AUDIT_HOOK_FAILED);
    }
}
