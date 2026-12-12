package com.kms.module.presentation.resource.in.mac;

/**
 * 密碼學安全隨機數產生請求資源載體（Pure Data Carrier — {@code V + N + Resource}）。
 *
 * @param lengthBytes   欲產生之隨機位元組數（8 ～ 1024）
 * @param entropySource 選填之熵源（例如 {@code platform}、{@code seal}、{@code all}）
 */
public record GenerateRandomBytesResource(
        int lengthBytes,
        String entropySource
) {
}
