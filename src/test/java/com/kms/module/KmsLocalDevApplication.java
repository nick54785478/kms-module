package com.kms.module;

import java.util.Map;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * 本機開發與 Swagger UI 實機對接 OpenBao 啟動器（僅位於 {@code src/test/java}，不打包進正式 SDK JAR）。
 *
 * <p>執行前請先啟動位於 {@code D:\桌面\中間件\kms} 之 OpenBao 容器（{@code http://localhost:8200}），
 * 並於環境變數設定 {@code KMS_OPENBAO_TOKEN}（或建立已列入 {@code .gitignore} 的 {@code application-local.yml}）。
 * 啟動後可直接開啟 {@code http://localhost:8080/swagger-ui.html} 實測模組 01 與 02 全部 API。
 */
@SpringBootApplication
public class KmsLocalDevApplication {

    /**
     * 啟動本機 KMS Web 測試伺服器（預設啟用 {@code openbao} Profile）。
     *
     * @param args 命令列參數
     */
    public static void main(String[] args) {
        SpringApplication app = new SpringApplication(KmsLocalDevApplication.class);
        app.setDefaultProperties(Map.of("spring.profiles.default", "openbao"));
        app.run(args);
    }
}
