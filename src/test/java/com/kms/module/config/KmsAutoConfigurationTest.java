package com.kms.module.config;

import static org.assertj.core.api.Assertions.assertThat;

import com.kms.module.application.shared.command.barrier.InitializeBarrierCommand;
import com.kms.module.application.shared.dto.barrier.BarrierInitializedResult;
import com.kms.module.application.shared.dto.barrier.BarrierStatus;
import com.kms.module.application.port.in.asymmetric.DecryptAsymmetricDataUseCase;
import com.kms.module.application.port.in.asymmetric.GetPublicKeyUseCase;
import com.kms.module.application.port.in.asymmetric.SignDataUseCase;
import com.kms.module.application.port.in.asymmetric.VerifySignatureUseCase;
import com.kms.module.application.port.in.audit.GetAuditMetricsUseCase;
import com.kms.module.application.port.in.audit.ListAuditEventsUseCase;
import com.kms.module.application.port.in.audit.VerifyAuditChainUseCase;
import com.kms.module.application.port.in.barrier.GetBarrierStatusUseCase;
import com.kms.module.application.port.in.barrier.InitializeBarrierUseCase;
import com.kms.module.application.port.in.barrier.RekeyBarrierUseCase;
import com.kms.module.application.port.in.barrier.SealBarrierUseCase;
import com.kms.module.application.port.in.barrier.UnsealBarrierUseCase;
import com.kms.module.application.port.in.crypto.DecryptDataUseCase;
import com.kms.module.application.port.in.crypto.EncryptDataUseCase;
import com.kms.module.application.port.in.crypto.RewrapCiphertextUseCase;
import com.kms.module.application.port.in.envelope.OpenDataUseCase;
import com.kms.module.application.port.in.envelope.OpenStreamUseCase;
import com.kms.module.application.port.in.envelope.SealDataUseCase;
import com.kms.module.application.port.in.envelope.SealStreamUseCase;
import com.kms.module.application.port.in.key.CreateKeyMaterialUseCase;
import com.kms.module.application.port.in.key.GetKeyMaterialUseCase;
import com.kms.module.application.port.in.key.ImportKeyVersionUseCase;
import com.kms.module.application.port.in.key.ListKeyMaterialsUseCase;
import com.kms.module.application.port.in.key.PurgeKeyUseCase;
import com.kms.module.application.port.in.key.RotateKeyUseCase;
import com.kms.module.application.port.in.key.TrimKeyVersionsUseCase;
import com.kms.module.application.port.in.key.UpdateKeyDeletionProtectionUseCase;
import com.kms.module.application.port.in.key.UpdateKeyVersionPolicyUseCase;
import com.kms.module.application.port.in.mac.GenerateRandomBytesUseCase;
import com.kms.module.application.port.in.mac.SignMacUseCase;
import com.kms.module.application.port.in.mac.VerifyMacUseCase;
import com.kms.module.application.port.in.routing.ListCryptoBackendsUseCase;
import com.kms.module.application.port.in.routing.MigrateCiphertextBackendUseCase;
import com.kms.module.application.port.in.routing.SwitchPrimaryBackendUseCase;
import com.kms.module.application.port.out.asymmetric.AsymmetricCryptoProviderPort;
import com.kms.module.application.port.out.asymmetric.LocalSignatureVerifierPort;
import com.kms.module.application.port.out.asymmetric.PublicKeyCacheProviderPort;
import com.kms.module.application.port.out.audit.AuditTrailRepositoryPort;
import com.kms.module.application.port.out.barrier.BarrierProviderPort;
import com.kms.module.application.port.out.crypto.SymmetricCryptoProviderPort;
import com.kms.module.application.port.out.envelope.DataKeyGeneratorPort;
import com.kms.module.application.port.out.envelope.DekCacheProviderPort;
import com.kms.module.application.port.out.envelope.LocalAeadEncryptorPort;
import com.kms.module.application.port.out.key.KeyCatalogRepositoryPort;
import com.kms.module.application.port.out.key.KeyLifecycleProviderPort;
import com.kms.module.application.port.out.mac.MacAndRandomProviderPort;
import com.kms.module.application.port.out.routing.CryptoBackendRouterPort;
import com.kms.module.application.port.out.routing.ResilientCallExecutorPort;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.adapter.asymmetric.InMemoryAsymmetricCryptoProviderAdapter;
import com.kms.module.infrastructure.adapter.barrier.InMemoryBarrierProviderAdapter;
import com.kms.module.infrastructure.adapter.envelope.InMemoryDataKeyGeneratorAdapter;
import com.kms.module.infrastructure.adapter.key.InMemoryKeyLifecycleProviderAdapter;
import com.kms.module.infrastructure.adapter.mac.InMemoryMacAndRandomProviderAdapter;
import com.kms.module.infrastructure.adapter.crypto.InMemorySymmetricCryptoProviderAdapter;
import com.kms.module.infrastructure.adapter.key.NoopKeyCatalogRepositoryAdapter;
import com.kms.module.infrastructure.adapter.asymmetric.OpenBaoAsymmetricCryptoProviderAdapter;
import com.kms.module.infrastructure.adapter.barrier.OpenBaoBarrierProviderAdapter;
import com.kms.module.infrastructure.adapter.envelope.OpenBaoDataKeyGeneratorAdapter;
import com.kms.module.infrastructure.adapter.key.OpenBaoKeyLifecycleProviderAdapter;
import com.kms.module.infrastructure.adapter.mac.OpenBaoMacAndRandomProviderAdapter;
import com.kms.module.infrastructure.adapter.crypto.OpenBaoSymmetricCryptoProviderAdapter;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.presentation.advice.KmsExceptionHandler;
import com.kms.module.presentation.controller.AsymmetricCryptoController;
import com.kms.module.presentation.controller.AuditController;
import com.kms.module.presentation.controller.BarrierController;
import com.kms.module.presentation.controller.EnvelopeCryptoController;
import com.kms.module.presentation.controller.KeyLifecycleController;
import com.kms.module.presentation.controller.MacAndRandomController;
import com.kms.module.presentation.controller.RoutingController;
import com.kms.module.presentation.controller.SymmetricCryptoController;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;

/**
 * Spring Boot 4.1.0 {@link KmsAutoConfiguration} 自動組裝測試。
 */
class KmsAutoConfigurationTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(KmsAutoConfiguration.class));

    /**
     * Feature: Spring Boot 4.1.0 KMS 自動裝配
     * Scenario: 預設未指定 kms.provider 時自動裝配 OpenBao 引擎與全部 5 個保險箱 UseCase
     *   Given 一個套用 KmsAutoConfiguration 且無自訂屬性的 Spring Context
     *   When 啟動 Context
     *   Then BarrierProviderPort 應為 OpenBaoBarrierProviderAdapter
     *   And 全部 5 個保險箱 UseCase Bean 皆已註冊可用
     */
    @Test
    void shouldAutoConfigureOpenBaoProviderByDefault() {
        contextRunner.run(context -> {
            assertThat(context).hasSingleBean(BarrierProviderPort.class);
            assertThat(context.getBean(BarrierProviderPort.class))
                    .isInstanceOf(OpenBaoBarrierProviderAdapter.class);
            assertThat(context).hasSingleBean(KeyLifecycleProviderPort.class);
            assertThat(context.getBean(KeyLifecycleProviderPort.class))
                    .isInstanceOf(OpenBaoKeyLifecycleProviderAdapter.class);
            assertThat(context).hasSingleBean(SymmetricCryptoProviderPort.class);
            assertThat(context.getBean(SymmetricCryptoProviderPort.class))
                    .isInstanceOf(OpenBaoSymmetricCryptoProviderAdapter.class);
            assertThat(context).hasSingleBean(DataKeyGeneratorPort.class);
            assertThat(context.getBean(DataKeyGeneratorPort.class))
                    .isInstanceOf(OpenBaoDataKeyGeneratorAdapter.class);
            assertThat(context).hasSingleBean(AsymmetricCryptoProviderPort.class);
            assertThat(context.getBean(AsymmetricCryptoProviderPort.class))
                    .isInstanceOf(OpenBaoAsymmetricCryptoProviderAdapter.class);
            assertThat(context).hasSingleBean(MacAndRandomProviderPort.class);
            assertThat(context.getBean(MacAndRandomProviderPort.class))
                    .isInstanceOf(OpenBaoMacAndRandomProviderAdapter.class);
            assertThat(context).hasSingleBean(DekCacheProviderPort.class);
            assertThat(context).hasSingleBean(LocalAeadEncryptorPort.class);
            assertThat(context).hasSingleBean(PublicKeyCacheProviderPort.class);
            assertThat(context).hasSingleBean(LocalSignatureVerifierPort.class);
            assertThat(context.getBean(KeyCatalogRepositoryPort.class))
                    .isInstanceOf(NoopKeyCatalogRepositoryAdapter.class);
            assertThat(context).hasSingleBean(InitializeBarrierUseCase.class);
            assertThat(context).hasSingleBean(UnsealBarrierUseCase.class);
            assertThat(context).hasSingleBean(SealBarrierUseCase.class);
            assertThat(context).hasSingleBean(RekeyBarrierUseCase.class);
            assertThat(context).hasSingleBean(GetBarrierStatusUseCase.class);
            assertThat(context).hasSingleBean(CreateKeyMaterialUseCase.class);
            assertThat(context).hasSingleBean(GetKeyMaterialUseCase.class);
            assertThat(context).hasSingleBean(ListKeyMaterialsUseCase.class);
            assertThat(context).hasSingleBean(RotateKeyUseCase.class);
            assertThat(context).hasSingleBean(UpdateKeyVersionPolicyUseCase.class);
            assertThat(context).hasSingleBean(UpdateKeyDeletionProtectionUseCase.class);
            assertThat(context).hasSingleBean(TrimKeyVersionsUseCase.class);
            assertThat(context).hasSingleBean(PurgeKeyUseCase.class);
            assertThat(context).hasSingleBean(ImportKeyVersionUseCase.class);
            assertThat(context).hasSingleBean(EncryptDataUseCase.class);
            assertThat(context).hasSingleBean(DecryptDataUseCase.class);
            assertThat(context).hasSingleBean(RewrapCiphertextUseCase.class);
            assertThat(context).hasSingleBean(SealDataUseCase.class);
            assertThat(context).hasSingleBean(OpenDataUseCase.class);
            assertThat(context).hasSingleBean(SealStreamUseCase.class);
            assertThat(context).hasSingleBean(OpenStreamUseCase.class);
            assertThat(context).hasSingleBean(SignDataUseCase.class);
            assertThat(context).hasSingleBean(VerifySignatureUseCase.class);
            assertThat(context).hasSingleBean(GetPublicKeyUseCase.class);
            assertThat(context).hasSingleBean(DecryptAsymmetricDataUseCase.class);
            assertThat(context).hasSingleBean(SignMacUseCase.class);
            assertThat(context).hasSingleBean(VerifyMacUseCase.class);
            assertThat(context).hasSingleBean(GenerateRandomBytesUseCase.class);
            assertThat(context).hasSingleBean(CryptoBackendRouterPort.class);
            assertThat(context).hasSingleBean(ResilientCallExecutorPort.class);
            assertThat(context).hasSingleBean(ListCryptoBackendsUseCase.class);
            assertThat(context).hasSingleBean(SwitchPrimaryBackendUseCase.class);
            assertThat(context).hasSingleBean(MigrateCiphertextBackendUseCase.class);
            assertThat(context).hasSingleBean(AuditTrailRepositoryPort.class);
            assertThat(context).hasSingleBean(ListAuditEventsUseCase.class);
            assertThat(context).hasSingleBean(VerifyAuditChainUseCase.class);
            assertThat(context).hasSingleBean(GetAuditMetricsUseCase.class);
        });
    }

    /**
     * Feature: Spring Boot 4.1.0 KMS 自動裝配與優雅關閉清零
     * Scenario: 設定 kms.provider=in-memory 時切換為記憶體引擎，且 Context 關閉時自動清零快取
     *   Given 設定 kms.provider=in-memory 的 Spring Context
     *   When 啟動 Context、執行初始化並存入一筆快取敏感資料，隨後關閉 Context
     *   Then BarrierProviderPort 應為 InMemoryBarrierProviderAdapter
     *   And Context 關閉後該筆快取敏感資料的 SecretBytes 必已自動清零
     */
    @Test
    void shouldSwitchToInMemoryProviderAndZeroizeCacheOnContextClose() {
        SecretBytes cachedSecret = SecretBytes.fromUtf8("shutdown-zeroize-check-dek");

        contextRunner
                .withPropertyValues("kms.provider=in-memory")
                .run(context -> {
                    assertThat(context.getBean(BarrierProviderPort.class))
                            .isInstanceOf(InMemoryBarrierProviderAdapter.class);
                    assertThat(context.getBean(KeyLifecycleProviderPort.class))
                            .isInstanceOf(InMemoryKeyLifecycleProviderAdapter.class);
                    assertThat(context.getBean(SymmetricCryptoProviderPort.class))
                            .isInstanceOf(InMemorySymmetricCryptoProviderAdapter.class);
                    assertThat(context.getBean(DataKeyGeneratorPort.class))
                            .isInstanceOf(InMemoryDataKeyGeneratorAdapter.class);
                    assertThat(context.getBean(AsymmetricCryptoProviderPort.class))
                            .isInstanceOf(InMemoryAsymmetricCryptoProviderAdapter.class);
                    assertThat(context.getBean(MacAndRandomProviderPort.class))
                            .isInstanceOf(InMemoryMacAndRandomProviderAdapter.class);

                    InitializeBarrierUseCase initUseCase = context.getBean(InitializeBarrierUseCase.class);
                    BarrierInitializedResult result = initUseCase.initialize(new InitializeBarrierCommand(3, 2));
                    assertThat(result.status()).isEqualTo(BarrierStatus.SEALED);

                    ZeroizingCaffeineCache cache = context.getBean(ZeroizingCaffeineCache.class);
                    cache.put("dek:test", cachedSecret::zeroize);
                    assertThat(cachedSecret.isZeroized()).isFalse();
                });

        assertThat(cachedSecret.isZeroized()).isTrue();
    }

    /**
     * Feature: Spring Boot 4.1.0 Presentation WebMVC 自動裝配
     * Scenario: 在 Servlet Web 環境依 kms.web.enabled 開關決定是否自動註冊 BarrierController
     *   Given 一個套用 KmsAutoConfiguration 與 KmsWebAutoConfiguration 的 Servlet Web Context
     *   When 預設啟用 kms.web.enabled=true 與顯式關閉 kms.web.enabled=false
     *   Then 啟用時應自動註冊 BarrierController 與 KmsExceptionHandler
     *   And 關閉時不應註冊任何 Web Controller Bean
     */
    @Test
    void shouldAutoConfigureWebControllerConditionallyInServletWebApp() {
        WebApplicationContextRunner webRunner = new WebApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(KmsAutoConfiguration.class, KmsWebAutoConfiguration.class))
                .withPropertyValues("kms.provider=in-memory");

        webRunner.run(context -> {
            assertThat(context).hasSingleBean(BarrierController.class);
            assertThat(context).hasSingleBean(KeyLifecycleController.class);
            assertThat(context).hasSingleBean(SymmetricCryptoController.class);
            assertThat(context).hasSingleBean(EnvelopeCryptoController.class);
            assertThat(context).hasSingleBean(AsymmetricCryptoController.class);
            assertThat(context).hasSingleBean(MacAndRandomController.class);
            assertThat(context).hasSingleBean(RoutingController.class);
            assertThat(context).hasSingleBean(AuditController.class);
            assertThat(context).hasSingleBean(KmsExceptionHandler.class);
        });

        webRunner.withPropertyValues("kms.web.enabled=false").run(context -> {
            assertThat(context).doesNotHaveBean(BarrierController.class);
            assertThat(context).doesNotHaveBean(KeyLifecycleController.class);
            assertThat(context).doesNotHaveBean(SymmetricCryptoController.class);
            assertThat(context).doesNotHaveBean(EnvelopeCryptoController.class);
            assertThat(context).doesNotHaveBean(AsymmetricCryptoController.class);
            assertThat(context).doesNotHaveBean(MacAndRandomController.class);
            assertThat(context).doesNotHaveBean(RoutingController.class);
            assertThat(context).doesNotHaveBean(AuditController.class);
            assertThat(context).doesNotHaveBean(KmsExceptionHandler.class);
        });
    }
}
