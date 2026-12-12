package com.kms.module;

import java.util.Map;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;

/**
 * KMS 模組 Spring Boot 4.1.0 主啟動入口。
 *
 * <p>本類別採用 {@link SpringBootConfiguration} 與 {@link EnableAutoConfiguration}，
 * 讓所有模組 Bean 經由 {@code META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports}
 * 統一進行條件式自動裝配，並搭配 {@code src/main/resources/application.yml} 進行組態管理。
 *
 * <p>於任何 IDE（IntelliJ IDEA / VS Code / Eclipse）直接執行本類別或執行 {@code mvn spring-boot:run}
 * 即可啟動服務，並於 {@code http://localhost:8080/swagger-ui.html} 開啟 Swagger UI 測試模組 01～06 全部 API：
 * <ul>
 *   <li>對接本機 OpenBao（預設）：設定環境變數 {@code KMS_OPENBAO_TOKEN=<Token>} 或建立
 *       {@code src/main/resources/application-local.yml}（已列入 {@code .gitignore}）後啟動。</li>
 *   <li>零依賴記憶體模式：啟動參數加入 {@code --kms.provider=in-memory}（或環境變數 {@code KMS_PROVIDER=in-memory}）。</li>
 * </ul>
 */
@SpringBootConfiguration
@EnableAutoConfiguration
public class Application {

    private static final String EXCLUDED_JPA_AUTOCONFIGS = String.join(",",
            "org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration",
            "org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration",
            "org.springframework.boot.data.jpa.autoconfigure.DataJpaRepositoriesAutoConfiguration"
    );

    /**
     * 啟動 KMS 模組 Spring Boot 4.1.0 應用程式。
     *
     * @param args 命令列啟動參數
     */
    public static void main(String[] args) {
        SpringApplication app = new SpringApplication(Application.class);
        if (!isJpaExplicitlyEnabled(args)) {
            app.setDefaultProperties(Map.of("spring.autoconfigure.exclude", EXCLUDED_JPA_AUTOCONFIGS));
        }
        app.run(args);
    }

    private static boolean isJpaExplicitlyEnabled(String[] args) {
        if ("true".equalsIgnoreCase(System.getProperty("kms.persistence.jpa.enabled"))
                || "true".equalsIgnoreCase(System.getenv("KMS_JPA_ENABLED"))
                || "true".equalsIgnoreCase(System.getenv("KMS_PERSISTENCE_JPA_ENABLED"))) {
            return true;
        }
        if (args != null) {
            for (String arg : args) {
                if (arg != null && arg.contains("kms.persistence.jpa.enabled=true")) {
                    return true;
                }
            }
        }
        return false;
    }
}
