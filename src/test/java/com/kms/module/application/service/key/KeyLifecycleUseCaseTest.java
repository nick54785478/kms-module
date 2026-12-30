package com.kms.module.application.service.key;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.kms.module.application.assembler.KeyLifecycleResultAssembler;
import com.kms.module.application.port.out.audit.AuditTrailRepositoryPort;
import com.kms.module.application.service.audit.AuditCommandService;
import com.kms.module.application.shared.command.audit.RecordAuditEventCommand;
import com.kms.module.application.shared.command.key.CreateKeyMaterialCommand;
import com.kms.module.application.shared.command.key.ImportKeyVersionCommand;
import com.kms.module.application.shared.command.key.PurgeKeyCommand;
import com.kms.module.application.shared.command.key.RotateKeyCommand;
import com.kms.module.application.shared.command.key.TrimKeyVersionsCommand;
import com.kms.module.application.shared.command.key.UpdateKeyDeletionProtectionCommand;
import com.kms.module.application.shared.command.key.UpdateKeyVersionPolicyCommand;
import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.dto.barrier.BarrierInitializedResult;
import com.kms.module.application.shared.dto.key.KeyDeletionProtectionUpdatedResult;
import com.kms.module.application.shared.dto.key.KeyMaterialCreatedResult;
import com.kms.module.application.shared.dto.key.KeyPurgedResult;
import com.kms.module.application.shared.dto.key.KeyRotatedResult;
import com.kms.module.application.shared.dto.key.KeyVersionImportedResult;
import com.kms.module.application.shared.dto.key.KeyVersionPolicyUpdatedResult;
import com.kms.module.application.shared.dto.key.KeyVersionsTrimmedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.dto.provider.KeyCatalogRecord;
import com.kms.module.application.shared.exception.AuditRecordingFailedException;
import com.kms.module.application.shared.exception.BarrierNotInitializedException;
import com.kms.module.application.shared.exception.BarrierSealedException;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.exception.KeyAlreadyExistsException;
import com.kms.module.application.shared.exception.KeyNotFoundException;
import com.kms.module.application.shared.exception.KeyVersionUnusableException;
import com.kms.module.application.shared.query.key.GetKeyMaterialQuery;
import com.kms.module.application.shared.query.key.ListKeyMaterialsQuery;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.application.shared.view.key.KeyMaterialGottenView;
import com.kms.module.application.shared.view.key.KeyMaterialSearchedView;
import com.kms.module.infrastructure.adapter.cache.CaffeineCacheCleanerAdapter;
import com.kms.module.infrastructure.adapter.key.InMemoryKeyLifecycleProviderAdapter;
import com.kms.module.infrastructure.adapter.key.NoopKeyCatalogRepositoryAdapter;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

/**
 * 模組 02（Key Lifecycle &amp; BYOK）全部 9 個 UseCase 之 BDD 業務情境測試。
 */
class KeyLifecycleUseCaseTest {

    private InMemoryBarrierStore barrierStore;
    private InMemoryKeyStore keyStore;
    private ZeroizingCaffeineCache cache;
    private List<RecordAuditEventCommand> auditEvents;
    private AtomicLong clockMs;
    private KeyLifecycleCommandService commandService;
    private KeyLifecycleQueryService queryService;

    @BeforeEach
    void setUp() {
        this.barrierStore = new InMemoryBarrierStore();
        this.keyStore = new InMemoryKeyStore(barrierStore);
        this.cache = new ZeroizingCaffeineCache(64, Duration.ofMinutes(5));
        this.auditEvents = new ArrayList<>();
        this.clockMs = new AtomicLong(1_700_000_000_000L);

        InMemoryKeyLifecycleProviderAdapter providerAdapter = new InMemoryKeyLifecycleProviderAdapter(keyStore);
        KeyLifecycleResultAssembler assembler = new KeyLifecycleResultAssembler();
        this.commandService = new KeyLifecycleCommandService(
                providerAdapter,
                new NoopKeyCatalogRepositoryAdapter(),
                new CaffeineCacheCleanerAdapter(cache),
                auditEvents::add,
                () -> clockMs.addAndGet(5L),
                assembler
        );
        this.queryService = new KeyLifecycleQueryService(providerAdapter, assembler);
    }

    private void initializeAndUnsealBarrier() {
        BarrierProviderInitializedResult init = barrierStore.initialize(3, 2);
        barrierStore.unseal(init.unsealShares().get(0));
        barrierStore.unseal(init.unsealShares().get(1));
    }

    /**
     * Feature: 保險箱封存門禁保護 (Vault Barrier Gate)
     * Scenario: 當保險箱未初始化或已封存時，禁止建立或查詢任何業務金鑰
     *   Given 保險箱尚未初始化
     *   When 嘗試建立業務金鑰
     *   Then 應拋出 BarrierNotInitializedException
     *   When 初始化但尚未解封，再次嘗試建立金鑰
     *   Then 應拋出 BarrierSealedException
     */
    @Test
    void shouldRejectKeyOperationsWhenBarrierUninitializedOrSealed() {
        KeyRef ref = KeyRef.parse("keys/payment-kek");
        KeySpec spec = new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE);

        assertThatThrownBy(() -> commandService.createKey(new CreateKeyMaterialCommand(ref, spec, false)))
                .isInstanceOf(BarrierNotInitializedException.class);

        barrierStore.initialize(3, 2);

        assertThatThrownBy(() -> commandService.createKey(new CreateKeyMaterialCommand(ref, spec, false)))
                .isInstanceOf(BarrierSealedException.class);
        assertThat(auditEvents).hasSize(2);
        assertThat(auditEvents).allMatch(e -> e.outcome() == AuditOutcome.FAILURE);
    }

    /**
     * Feature: 建立與查詢各類業務金鑰 (Create & Get & List)
     * Scenario: 成功建立對稱、非對稱 Ed25519 與 HMAC 金鑰，並驗證公鑰可見、私鑰不外洩與前綴篩選
     *   Given 已解封之金鑰保險箱
     *   When 建立 AES-256-GCM、Ed25519 與 HMAC-SHA256 三把金鑰
     *   Then 對稱與 HMAC 金鑰建立成功且版本為 1，Ed25519 查詢結果包含 PEM 公鑰且不可匯出
     *   And 使用前綴過濾 listKeys 僅回傳符合前綴之金鑰路徑
     *   And 重複建立同名金鑰時應拋出 KeyAlreadyExistsException
     */
    @Test
    void shouldCreateGetAndListSymmetricAsymmetricAndHmacKeys() {
        initializeAndUnsealBarrier();

        KeyRef aesRef = KeyRef.parse("keys/orders-aes");
        KeyRef signRef = KeyRef.parse("keys/orders-ed25519");
        KeyRef macRef = KeyRef.parse("keys/billing-hmac");

        KeyMaterialCreatedResult aesCreated = commandService.createKey(new CreateKeyMaterialCommand(
                aesRef,
                new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                false
        ));
        assertThat(aesCreated.latestVersion()).isEqualTo(1);
        assertThat(aesCreated.providerId()).isEqualTo("in-memory");

        commandService.createKey(new CreateKeyMaterialCommand(
                signRef,
                new KeySpec(KeyPurpose.ASYMMETRIC_SIGN, KeyAlgorithm.ED25519, ProtectionLevel.SOFTWARE),
                false
        ));
        commandService.createKey(new CreateKeyMaterialCommand(
                macRef,
                new KeySpec(KeyPurpose.MAC, KeyAlgorithm.HMAC_SHA256, ProtectionLevel.SOFTWARE),
                false
        ));

        KeyMaterialGottenView signView = queryService.getKey(new GetKeyMaterialQuery(signRef));
        assertThat(signView.exportable()).isFalse();
        assertThat(signView.versions()).hasSize(1);
        assertThat(signView.versions().get(0).publicKeyPem()).contains("BEGIN PUBLIC KEY");

        KeyMaterialSearchedView ordersList = queryService.listKeys(new ListKeyMaterialsQuery("keys/orders-"));
        assertThat(ordersList.keyRefs()).containsExactly("keys/orders-aes", "keys/orders-ed25519");
        assertThat(ordersList.totalCount()).isEqualTo(2);

        assertThatThrownBy(() -> commandService.createKey(new CreateKeyMaterialCommand(
                aesRef,
                new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                false
        ))).isInstanceOf(KeyAlreadyExistsException.class);
    }

    /**
     * Feature: 金鑰輪換、組態門檻更新、裁剪舊版與不可逆清除 (Rotate, Config, Trim, Purge)
     * Scenario: 完整執行金鑰從建鑰到輪換至 v3、調高門檻、裁剪 v1 並清零快取與記憶體、最終開啟刪除並清除
     *   Given 一把已建立且本地快取已載入 DEK 的對稱金鑰
     *   When 輪換兩次至 v3、更新 minDecryptionVersion=2、裁剪 minAvailableVersion=2
     *   Then 本地快取條目應立即清零，且 v1 記憶體材料應已永久歸零不可用
     *   When 在未開啟 deletionAllowed 時嘗試 purgeKey
     *   Then 應拋出 KeyVersionUnusableException
     *   When 開啟 deletionAllowed=true 並以 confirmPurge=true 執行 purgeKey
     *   Then 整把金鑰應永久消失，後續 getKey 拋出 KeyNotFoundException
     */
    @Test
    void shouldRotateUpdateConfigTrimAndPurgeKeyWithCacheZeroization() {
        initializeAndUnsealBarrier();
        KeyRef keyRef = KeyRef.parse("keys/payment-kek");
        commandService.createKey(new CreateKeyMaterialCommand(
                keyRef,
                new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                false
        ));

        SecretBytes cachedDek = SecretBytes.fromUtf8("cached-dek-for-payment-kek");
        cache.put("dek:v1:keys/payment-kek:1", cachedDek::zeroize);

        KeyRotatedResult v2 = commandService.rotateKey(new RotateKeyCommand(keyRef));
        assertThat(v2.latestVersion()).isEqualTo(2);
        assertThat(v2.cachesInvalidated()).isTrue();
        assertThat(cachedDek.isZeroized()).isTrue();

        KeyRotatedResult v3 = commandService.rotateKey(new RotateKeyCommand(keyRef));
        assertThat(v3.latestVersion()).isEqualTo(3);

        KeyVersionPolicyUpdatedResult policyUpdated = commandService.updateKeyVersionPolicy(
                new UpdateKeyVersionPolicyCommand(keyRef, 2, 2)
        );
        assertThat(policyUpdated.minDecryptionVersion()).isEqualTo(2);
        assertThat(policyUpdated.minEncryptionVersion()).isEqualTo(2);
        assertThat(policyUpdated.cachesInvalidated()).isTrue();

        KeyVersionsTrimmedResult trimmed = commandService.trimKeyVersions(new TrimKeyVersionsCommand(keyRef, 2));
        assertThat(trimmed.minAvailableVersion()).isEqualTo(2);
        assertThat(keyStore.hasActiveMaterial(keyRef, 1)).isFalse();
        assertThat(keyStore.hasActiveMaterial(keyRef, 2)).isTrue();
        assertThat(keyStore.hasActiveMaterial(keyRef, 3)).isTrue();

        assertThatThrownBy(() -> commandService.purgeKey(new PurgeKeyCommand(keyRef, true)))
                .isInstanceOf(KeyVersionUnusableException.class);

        KeyDeletionProtectionUpdatedResult deletionUpdated = commandService.updateKeyDeletionProtection(
                new UpdateKeyDeletionProtectionCommand(keyRef, true)
        );
        assertThat(deletionUpdated.deletionAllowed()).isTrue();
        assertThat(deletionUpdated.cachesInvalidated()).isTrue();
        assertThat(auditEvents).extracting(RecordAuditEventCommand::operation)
                .contains("key.updateVersionPolicy", "key.updateDeletionProtection");

        KeyPurgedResult purged = commandService.purgeKey(new PurgeKeyCommand(keyRef, true));
        assertThat(purged.purged()).isTrue();
        assertThat(purged.cachesInvalidated()).isTrue();

        assertThatThrownBy(() -> queryService.getKey(new GetKeyMaterialQuery(keyRef)))
                .isInstanceOf(KeyNotFoundException.class);
    }

    /**
     * Feature: BYOK 自有金鑰匯入與強制記憶體清零 (ImportKeyVersionUseCase)
     * Scenario: 匯入企業自有 32-byte AES 金鑰並驗證 finally 必清零輸入 SecretBytes，且可控制是否允許輪換
     *   Given 已解封之保險箱與一組 32-byte 外部金鑰材料
     *   When 以 allowRotation=false 執行 importKeyVersion 建立 v1，再匯入 v2
     *   Then v1 與 v2 皆匯入成功且兩次傳入的 SecretBytes 於方法返回後皆已清零
     *   And 嘗試對 allowRotation=false 的 BYOK 金鑰執行 rotateKey 時應拋出 InvalidKmsArgumentException
     */
    @Test
    void shouldImportByokVersionsAndAlwaysZeroizeInputSecretBytes() {
        initializeAndUnsealBarrier();
        KeyRef byokRef = KeyRef.parse("keys/byok-customer-key");
        KeySpec spec = new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE);

        SecretBytes rawV1 = SecretBytes.fromBytes(new byte[32]);
        KeyVersionImportedResult importedV1 = commandService.importKeyVersion(
                new ImportKeyVersionCommand(byokRef, spec, rawV1, false)
        );
        assertThat(importedV1.importedVersion()).isEqualTo(1);
        assertThat(rawV1.isZeroized()).isTrue();

        SecretBytes rawV2 = SecretBytes.fromBytes(new byte[32]);
        KeyVersionImportedResult importedV2 = commandService.importKeyVersion(
                new ImportKeyVersionCommand(byokRef, spec, rawV2, false)
        );
        assertThat(importedV2.importedVersion()).isEqualTo(2);
        assertThat(rawV2.isZeroized()).isTrue();

        KeyMaterialGottenView view = queryService.getKey(new GetKeyMaterialQuery(byokRef));
        assertThat(view.imported()).isTrue();
        assertThat(view.latestVersion()).isEqualTo(2);

        assertThatThrownBy(() -> commandService.rotateKey(new RotateKeyCommand(byokRef)))
                .isInstanceOf(InvalidKmsArgumentException.class);
    }

    /**
     * Feature: 金鑰生命週期 Fail-Closed 稽核防護
     * Scenario: 當啟用 Fail-Closed 且稽核通道故障時，敏感金鑰建立操作必須拋出 AuditRecordingFailedException
     *   Given 一個 auditFailClosed=true 且稽核通道必然失敗的 KeyLifecycleCommandService
     *   When 執行 createKey
     *   Then 必須拋出 AuditRecordingFailedException
     */
    @Test
    void shouldFailClosedWhenMandatoryAuditRecordingFails() {
        initializeAndUnsealBarrier();
        AuditTrailRepositoryPort failingRepo = Mockito.mock(AuditTrailRepositoryPort.class);
        Mockito.when(failingRepo.append(Mockito.any())).thenThrow(new IllegalStateException("audit sink down"));
        AuditCommandService strictAuditService = new AuditCommandService(
                failingRepo,
                event -> {
                },
                () -> 1_700_000_000_000L,
                true
        );
        KeyLifecycleCommandService strictService = new KeyLifecycleCommandService(
                new InMemoryKeyLifecycleProviderAdapter(keyStore),
                new NoopKeyCatalogRepositoryAdapter(),
                new CaffeineCacheCleanerAdapter(cache),
                strictAuditService,
                () -> 1_700_000_000_000L,
                new KeyLifecycleResultAssembler()
        );

        assertThatThrownBy(() -> strictService.createKey(new CreateKeyMaterialCommand(
                KeyRef.parse("keys/audit-strict-key"),
                new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                false
        ))).isInstanceOf(AuditRecordingFailedException.class);
    }

    /**
     * Feature: 金鑰生命週期操作稽核紀錄完整性
     * Scenario: 成功建立金鑰時寫入 ADMIN_ACTIVITY 類型之脫敏稽核事件
     *   Given 已解封之保險箱
     *   When 成功建立一把金鑰
     *   Then 稽核記錄應包含正確 operation、keyRef、keyVersion、providerId 與 SUCCESS 狀態
     */
    @Test
    void shouldRecordAdminActivityAuditEventOnKeyCreation() {
        initializeAndUnsealBarrier();
        KeyRef keyRef = KeyRef.parse("keys/audit-check-key");
        commandService.createKey(new CreateKeyMaterialCommand(
                keyRef,
                new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                false
        ));

        assertThat(auditEvents).hasSize(1);
        RecordAuditEventCommand record = auditEvents.get(0);
        assertThat(record.category()).isEqualTo(AuditCategory.ADMIN_ACTIVITY);
        assertThat(record.operation()).isEqualTo("key.create");
        assertThat(record.keyRef()).isEqualTo("keys/audit-check-key");
        assertThat(record.keyVersion()).isEqualTo(1);
        assertThat(record.outcome()).isEqualTo(AuditOutcome.SUCCESS);
    }
}
