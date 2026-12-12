package com.kms.module;

import static org.assertj.core.api.Assertions.assertThat;

import com.kms.module.presentation.controller.AsymmetricCryptoController;
import com.kms.module.presentation.controller.AuditController;
import com.kms.module.presentation.controller.BarrierController;
import com.kms.module.presentation.controller.EnvelopeCryptoController;
import com.kms.module.presentation.controller.KeyLifecycleController;
import com.kms.module.presentation.controller.MacAndRandomController;
import com.kms.module.presentation.controller.RoutingController;
import com.kms.module.presentation.controller.SymmetricCryptoController;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.test.context.TestPropertySource;

/**
 * {@link Application} 主啟動類別零資料庫 Web 容器啟動驗證測試。
 */
@SpringBootTest(
        classes = Application.class,
        webEnvironment = SpringBootTest.WebEnvironment.MOCK
)
@TestPropertySource(properties = {
        "kms.provider=in-memory",
        "kms.web.enabled=true",
        "kms.persistence.jpa.enabled=false",
        "spring.autoconfigure.exclude="
                + "org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration,"
                + "org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration,"
                + "org.springframework.boot.data.jpa.autoconfigure.DataJpaRepositoriesAutoConfiguration"
})
class ApplicationStartupTest {

    @Autowired
    private ApplicationContext context;

    /**
     * Feature: 主啟動入口 Application.java 啟動驗證
     * Scenario: 免資料庫設定即可透過 Application 啟動 Spring Boot Web Context 並自動註冊全部 8 個模組 Controller
     *   Given 以 Application 啟動且關閉 JPA 的測試環境
     *   When 檢查 ApplicationContext 中的 Bean
     *   Then 模組 01 至 08 全部 8 個 REST Controller 皆已自動註冊可用
     */
    @Test
    void shouldBootApplicationAndRegisterAllEightModuleControllers() {
        assertThat(context.getBean(BarrierController.class)).isNotNull();
        assertThat(context.getBean(KeyLifecycleController.class)).isNotNull();
        assertThat(context.getBean(SymmetricCryptoController.class)).isNotNull();
        assertThat(context.getBean(EnvelopeCryptoController.class)).isNotNull();
        assertThat(context.getBean(AsymmetricCryptoController.class)).isNotNull();
        assertThat(context.getBean(MacAndRandomController.class)).isNotNull();
        assertThat(context.getBean(RoutingController.class)).isNotNull();
        assertThat(context.getBean(AuditController.class)).isNotNull();
    }
}
