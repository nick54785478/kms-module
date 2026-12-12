package com.kms.module;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;

/**
 * KMS 模組 Spring Boot 4.1.0 主啟動入口。
 *
 * <p>本類別採用 {@link SpringBootConfiguration} 與 {@link EnableAutoConfiguration}，
 * 讓所有模組 Bean 經由 {@code META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports}
 * 統一進行條件式自動裝配，並搭配 {@code src/main/resources/application.yml}（含 MySQL JPA 持久化）管理組態。
 *
 * <p>於任何 IDE（IntelliJ IDEA / VS Code / Eclipse）直接執行本類別或執行 {@code mvn spring-boot:run}
 * 即可啟動服務，並於 {@code http://localhost:8080/swagger-ui.html} 開啟 Swagger UI 測試模組 01～08 全部 API：
 * <ul>
 *   <li>對接本機 OpenBao ＋ MySQL（預設）：於 {@code src/main/resources/application-local.yml}（已列入 {@code .gitignore}）
 *       或環境變數填入 {@code KMS_OPENBAO_TOKEN}、{@code KMS_DB_USERNAME} 與 {@code KMS_DB_PASSWORD} 後啟動。</li>
 *   <li>零依賴記憶體模式：啟動參數加入 {@code --kms.provider=in-memory --kms.persistence.jpa.enabled=false}。</li>
 * </ul>
 */
@SpringBootConfiguration
@EnableAutoConfiguration
public class Application {

    /**
     * 啟動 KMS 模組 Spring Boot 4.1.0 應用程式。
     *
     * @param args 命令列啟動參數
     */
    public static void main(String[] args) {
        SpringApplication.run(Application.class, args);
    }
}
