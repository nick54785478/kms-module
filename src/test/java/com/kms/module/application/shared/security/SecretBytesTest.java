package com.kms.module.application.shared.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

/**
 * {@link SecretBytes} 安全基元單元測試。
 */
class SecretBytesTest {

    /**
     * Feature: 敏感位元組安全基元保護
     * Scenario: 建立 SecretBytes 並檢查防日誌洩漏與防禦性複製
     *   Given 一個包含機密內容的位元組陣列
     *   When 透過 SecretBytes.fromBytes 建立容器並修改外部原始陣列
     *   Then 容器內部資料不受外部修改影響
     *   And 呼叫 toString 恆回傳 "[REDACTED]"
     */
    @Test
    void shouldProtectSecretWithDefensiveCopyAndRedactedToString() {
        byte[] raw = "top-secret-share".getBytes(StandardCharsets.UTF_8);
        try (SecretBytes secret = SecretBytes.fromBytes(raw)) {
            raw[0] = 'X';

            String exposed = secret.expose(bytes -> new String(bytes, StandardCharsets.UTF_8));
            assertThat(exposed).isEqualTo("top-secret-share");
            assertThat(secret.toString()).isEqualTo("[REDACTED]");
            assertThat(secret.length()).isEqualTo(16);
        }
    }

    /**
     * Feature: 敏感位元組安全基元保護
     * Scenario: 呼叫 zeroize 或透過 try-with-resources 關閉容器後禁止再次讀取
     *   Given 一個已建立的 SecretBytes 實例
     *   When 呼叫 zeroize 清零記憶體（並重複呼叫確認冪等性）
     *   Then isZeroized 應為 true
     *   And 再次呼叫 expose 或 copyOut 必拋出 IllegalStateException
     */
    @Test
    void shouldZeroizeIdempotentlyAndRejectSubsequentReads() {
        SecretBytes secret = SecretBytes.fromUtf8("sensitive-dek-material");

        secret.zeroize();
        secret.zeroize();

        assertThat(secret.isZeroized()).isTrue();
        assertThatThrownBy(() -> secret.expose(bytes -> bytes.length))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(secret::copyOut)
                .isInstanceOf(IllegalStateException.class);
    }
}
