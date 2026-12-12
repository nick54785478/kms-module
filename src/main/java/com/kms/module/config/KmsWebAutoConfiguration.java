package com.kms.module.config;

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
import com.kms.module.presentation.advice.KmsExceptionHandler;
import com.kms.module.presentation.assembler.AsymmetricCryptoResourceAssembler;
import com.kms.module.presentation.assembler.AuditResourceAssembler;
import com.kms.module.presentation.assembler.BarrierResourceAssembler;
import com.kms.module.presentation.assembler.EnvelopeCryptoResourceAssembler;
import com.kms.module.presentation.assembler.KeyLifecycleResourceAssembler;
import com.kms.module.presentation.assembler.MacAndRandomResourceAssembler;
import com.kms.module.presentation.assembler.RoutingResourceAssembler;
import com.kms.module.presentation.assembler.SymmetricCryptoResourceAssembler;
import com.kms.module.presentation.controller.AsymmetricCryptoController;
import com.kms.module.presentation.controller.AuditController;
import com.kms.module.presentation.controller.BarrierController;
import com.kms.module.presentation.controller.EnvelopeCryptoController;
import com.kms.module.presentation.controller.KeyLifecycleController;
import com.kms.module.presentation.controller.MacAndRandomController;
import com.kms.module.presentation.controller.RoutingController;
import com.kms.module.presentation.controller.SymmetricCryptoController;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;

/**
 * KMS 模組 Presentation Layer（REST WebMVC）自動配置類別（Configuration Layer）。
 *
 * <p>僅於 Servlet Web 環境且 {@code kms.web.enabled=true}（預設）時自動註冊
 * {@link BarrierResourceAssembler}、{@link BarrierController} 與 {@link KmsExceptionHandler}，
 * 讓非 Web 之 CLI／純 SDK 專案不受影響，而 Web 專案可直接透過 HTTP 端點測試所有功能。
 */
@AutoConfiguration(after = KmsAutoConfiguration.class)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = "kms.web", name = "enabled", havingValue = "true", matchIfMissing = true)
public class KmsWebAutoConfiguration {

    /**
     * 註冊保險箱表現層資源防腐轉換器。
     *
     * @return {@link BarrierResourceAssembler}
     */
    @Bean
    @ConditionalOnMissingBean
    public BarrierResourceAssembler barrierResourceAssembler() {
        return new BarrierResourceAssembler();
    }

    /**
     * 註冊金鑰生命週期表現層資源防腐轉換器。
     *
     * @return {@link KeyLifecycleResourceAssembler}
     */
    @Bean
    @ConditionalOnMissingBean
    public KeyLifecycleResourceAssembler keyLifecycleResourceAssembler() {
        return new KeyLifecycleResourceAssembler();
    }

    /**
     * 註冊對稱加解密表現層資源防腐轉換器。
     *
     * @return {@link SymmetricCryptoResourceAssembler}
     */
    @Bean
    @ConditionalOnMissingBean
    public SymmetricCryptoResourceAssembler symmetricCryptoResourceAssembler() {
        return new SymmetricCryptoResourceAssembler();
    }

    /**
     * 註冊信封加密表現層資源防腐轉換器。
     *
     * @return {@link EnvelopeCryptoResourceAssembler}
     */
    @Bean
    @ConditionalOnMissingBean
    public EnvelopeCryptoResourceAssembler envelopeCryptoResourceAssembler() {
        return new EnvelopeCryptoResourceAssembler();
    }

    /**
     * 註冊非對稱加密與簽章表現層資源防腐轉換器。
     *
     * @return {@link AsymmetricCryptoResourceAssembler}
     */
    @Bean
    @ConditionalOnMissingBean
    public AsymmetricCryptoResourceAssembler asymmetricCryptoResourceAssembler() {
        return new AsymmetricCryptoResourceAssembler();
    }

    /**
     * 註冊訊息驗證碼與安全隨機數表現層資源防腐轉換器。
     *
     * @return {@link MacAndRandomResourceAssembler}
     */
    @Bean
    @ConditionalOnMissingBean
    public MacAndRandomResourceAssembler macAndRandomResourceAssembler() {
        return new MacAndRandomResourceAssembler();
    }

    /**
     * 註冊多後端路由與跨後端遷移表現層資源防腐轉換器。
     *
     * @return {@link RoutingResourceAssembler}
     */
    @Bean
    @ConditionalOnMissingBean
    public RoutingResourceAssembler routingResourceAssembler() {
        return new RoutingResourceAssembler();
    }

    /**
     * 註冊安全稽核表現層資源防腐轉換器。
     *
     * @return {@link AuditResourceAssembler}
     */
    @Bean
    @ConditionalOnMissingBean
    public AuditResourceAssembler auditResourceAssembler() {
        return new AuditResourceAssembler();
    }

    /**
     * 註冊金鑰保險箱 REST 控制器。
     *
     * @param initializeBarrierUseCase 初始化 UseCase
     * @param unsealBarrierUseCase     解封 UseCase
     * @param sealBarrierUseCase       封存 UseCase
     * @param rekeyBarrierUseCase      更換分片 UseCase
     * @param getBarrierStatusUseCase  查詢狀態 UseCase
     * @param assembler                表現層資源轉換器
     * @return {@link BarrierController}
     */
    @Bean
    @ConditionalOnMissingBean
    public BarrierController barrierController(
            InitializeBarrierUseCase initializeBarrierUseCase,
            UnsealBarrierUseCase unsealBarrierUseCase,
            SealBarrierUseCase sealBarrierUseCase,
            RekeyBarrierUseCase rekeyBarrierUseCase,
            GetBarrierStatusUseCase getBarrierStatusUseCase,
            BarrierResourceAssembler assembler
    ) {
        return new BarrierController(
                initializeBarrierUseCase,
                unsealBarrierUseCase,
                sealBarrierUseCase,
                rekeyBarrierUseCase,
                getBarrierStatusUseCase,
                assembler
        );
    }

    /**
     * 註冊金鑰生命週期與 BYOK REST 控制器。
     *
     * @param createKeyMaterialUseCase           建立金鑰 UseCase
     * @param getKeyMaterialUseCase              查詢單一金鑰 UseCase
     * @param listKeyMaterialsUseCase            列出金鑰清單 UseCase
     * @param rotateKeyUseCase                   輪換金鑰 UseCase
     * @param updateKeyVersionPolicyUseCase      更新金鑰版本門檻策略 UseCase
     * @param updateKeyDeletionProtectionUseCase 更新金鑰刪除保護開關 UseCase
     * @param trimKeyVersionsUseCase             裁剪舊版本 UseCase
     * @param purgeKeyUseCase                    不可逆清除金鑰 UseCase
     * @param importKeyVersionUseCase            BYOK 匯入 UseCase
     * @param assembler                          金鑰生命週期表現層資源轉換器
     * @return {@link KeyLifecycleController}
     */
    @Bean
    @ConditionalOnMissingBean
    public KeyLifecycleController keyLifecycleController(
            CreateKeyMaterialUseCase createKeyMaterialUseCase,
            GetKeyMaterialUseCase getKeyMaterialUseCase,
            ListKeyMaterialsUseCase listKeyMaterialsUseCase,
            RotateKeyUseCase rotateKeyUseCase,
            UpdateKeyVersionPolicyUseCase updateKeyVersionPolicyUseCase,
            UpdateKeyDeletionProtectionUseCase updateKeyDeletionProtectionUseCase,
            TrimKeyVersionsUseCase trimKeyVersionsUseCase,
            PurgeKeyUseCase purgeKeyUseCase,
            ImportKeyVersionUseCase importKeyVersionUseCase,
            KeyLifecycleResourceAssembler assembler
    ) {
        return new KeyLifecycleController(
                createKeyMaterialUseCase,
                getKeyMaterialUseCase,
                listKeyMaterialsUseCase,
                rotateKeyUseCase,
                updateKeyVersionPolicyUseCase,
                updateKeyDeletionProtectionUseCase,
                trimKeyVersionsUseCase,
                purgeKeyUseCase,
                importKeyVersionUseCase,
                assembler
        );
    }

    /**
     * 註冊對稱加解密與無明文重加密 REST 控制器。
     *
     * @param encryptDataUseCase      直接對稱加密 UseCase
     * @param decryptDataUseCase      直接對稱解密 UseCase
     * @param rewrapCiphertextUseCase 無明文重加密 UseCase
     * @param assembler               對稱加解密表現層資源轉換器
     * @return {@link SymmetricCryptoController}
     */
    @Bean
    @ConditionalOnMissingBean
    public SymmetricCryptoController symmetricCryptoController(
            EncryptDataUseCase encryptDataUseCase,
            DecryptDataUseCase decryptDataUseCase,
            RewrapCiphertextUseCase rewrapCiphertextUseCase,
            SymmetricCryptoResourceAssembler assembler
    ) {
        return new SymmetricCryptoController(
                encryptDataUseCase,
                decryptDataUseCase,
                rewrapCiphertextUseCase,
                assembler
        );
    }

    /**
     * 註冊信封加密與大檔案串流加密 REST 控制器。
     *
     * @param sealDataUseCase   單筆信封加密 UseCase
     * @param openDataUseCase   單筆信封解密 UseCase
     * @param sealStreamUseCase 大檔案串流加密 UseCase
     * @param openStreamUseCase 大檔案串流解密 UseCase
     * @param assembler         信封加密表現層資源轉換器
     * @return {@link EnvelopeCryptoController}
     */
    @Bean
    @ConditionalOnMissingBean
    public EnvelopeCryptoController envelopeCryptoController(
            SealDataUseCase sealDataUseCase,
            OpenDataUseCase openDataUseCase,
            SealStreamUseCase sealStreamUseCase,
            OpenStreamUseCase openStreamUseCase,
            EnvelopeCryptoResourceAssembler assembler
    ) {
        return new EnvelopeCryptoController(
                sealDataUseCase,
                openDataUseCase,
                sealStreamUseCase,
                openStreamUseCase,
                assembler
        );
    }

    /**
     * 註冊非對稱加密、數位簽章與公鑰管理 REST 控制器。
     *
     * @param signDataUseCase              數位簽章 UseCase
     * @param verifySignatureUseCase       本地公鑰快取驗章 UseCase
     * @param getPublicKeyUseCase          公鑰匯出 UseCase
     * @param decryptAsymmetricDataUseCase 非對稱私鑰解密 UseCase
     * @param assembler                    非對稱表現層資源轉換器
     * @return {@link AsymmetricCryptoController}
     */
    @Bean
    @ConditionalOnMissingBean
    public AsymmetricCryptoController asymmetricCryptoController(
            SignDataUseCase signDataUseCase,
            VerifySignatureUseCase verifySignatureUseCase,
            GetPublicKeyUseCase getPublicKeyUseCase,
            DecryptAsymmetricDataUseCase decryptAsymmetricDataUseCase,
            AsymmetricCryptoResourceAssembler assembler
    ) {
        return new AsymmetricCryptoController(
                signDataUseCase,
                verifySignatureUseCase,
                getPublicKeyUseCase,
                decryptAsymmetricDataUseCase,
                assembler
        );
    }

    /**
     * 註冊訊息驗證碼（HMAC）與安全隨機數 REST 控制器。
     *
     * @param signMacUseCase             HMAC 計算 UseCase
     * @param verifyMacUseCase           HMAC 驗證 UseCase
     * @param generateRandomBytesUseCase 安全隨機數產生 UseCase
     * @param assembler                  表現層資源轉換器
     * @return {@link MacAndRandomController}
     */
    @Bean
    @ConditionalOnMissingBean
    public MacAndRandomController macAndRandomController(
            SignMacUseCase signMacUseCase,
            VerifyMacUseCase verifyMacUseCase,
            GenerateRandomBytesUseCase generateRandomBytesUseCase,
            MacAndRandomResourceAssembler assembler
    ) {
        return new MacAndRandomController(
                signMacUseCase,
                verifyMacUseCase,
                generateRandomBytesUseCase,
                assembler
        );
    }

    /**
     * 註冊多保護等級與跨後端遷移 REST 控制器。
     *
     * @param listCryptoBackendsUseCase       查詢後端引擎清單 UseCase
     * @param switchPrimaryBackendUseCase     切換主力寫入後端 UseCase
     * @param migrateCiphertextBackendUseCase 跨後端密文遷移 UseCase
     * @param assembler                       多後端表現層資源轉換器
     * @return {@link RoutingController}
     */
    @Bean
    @ConditionalOnMissingBean
    public RoutingController routingController(
            ListCryptoBackendsUseCase listCryptoBackendsUseCase,
            SwitchPrimaryBackendUseCase switchPrimaryBackendUseCase,
            MigrateCiphertextBackendUseCase migrateCiphertextBackendUseCase,
            RoutingResourceAssembler assembler
    ) {
        return new RoutingController(
                listCryptoBackendsUseCase,
                switchPrimaryBackendUseCase,
                migrateCiphertextBackendUseCase,
                assembler
        );
    }

    /**
     * 註冊安全稽核與防竄改雜湊鏈 REST 控制器。
     *
     * @param listAuditEventsUseCase  查詢稽核事件 UseCase
     * @param verifyAuditChainUseCase 驗證雜湊鏈完整性 UseCase
     * @param getAuditMetricsUseCase  查詢營運觀測指標 UseCase
     * @param assembler               稽核表現層資源轉換器
     * @return {@link AuditController}
     */
    @Bean
    @ConditionalOnMissingBean
    public AuditController auditController(
            ListAuditEventsUseCase listAuditEventsUseCase,
            VerifyAuditChainUseCase verifyAuditChainUseCase,
            GetAuditMetricsUseCase getAuditMetricsUseCase,
            AuditResourceAssembler assembler
    ) {
        return new AuditController(
                listAuditEventsUseCase,
                verifyAuditChainUseCase,
                getAuditMetricsUseCase,
                assembler
        );
    }

    /**
     * 註冊 KMS 全域 REST 例外處理器。
     *
     * @param assembler 表現層資源轉換器
     * @return {@link KmsExceptionHandler}
     */
    @Bean
    @ConditionalOnMissingBean
    public KmsExceptionHandler kmsExceptionHandler(BarrierResourceAssembler assembler) {
        return new KmsExceptionHandler(assembler);
    }

    /**
     * 註冊 KMS 模組 OpenAPI 3 文件中繼資訊（宿主系統可自行宣告 {@link OpenAPI} Bean 覆寫）。
     *
     * @return {@link OpenAPI} 規格描述物件
     */
    @Bean
    @ConditionalOnClass(OpenAPI.class)
    @ConditionalOnMissingBean
    public OpenAPI kmsOpenApi() {
        return new OpenAPI()
                .info(new Info()
                        .title("KMS Module API")
                        .version("0.1.0-SNAPSHOT")
                        .description("Hexagonal Infrastructure Extension / SDK for Key Management Service backed by OpenBao"));
    }
}
