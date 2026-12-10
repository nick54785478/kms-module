package com.kms.module.config;

import com.kms.module.application.port.in.barrier.GetBarrierStatusUseCase;
import com.kms.module.application.port.in.barrier.InitializeBarrierUseCase;
import com.kms.module.application.port.in.barrier.RekeyBarrierUseCase;
import com.kms.module.application.port.in.barrier.SealBarrierUseCase;
import com.kms.module.application.port.in.barrier.UnsealBarrierUseCase;
import com.kms.module.presentation.advice.KmsExceptionHandler;
import com.kms.module.presentation.assembler.BarrierResourceAssembler;
import com.kms.module.presentation.controller.BarrierController;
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
     * 註冊表現層資源防腐轉換器。
     *
     * @return {@link BarrierResourceAssembler}
     */
    @Bean
    @ConditionalOnMissingBean
    public BarrierResourceAssembler barrierResourceAssembler() {
        return new BarrierResourceAssembler();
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
