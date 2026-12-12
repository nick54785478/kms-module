package com.kms.module.presentation.resource.out.mac;

/**
 * 密碼學安全隨機數產生回應資源載體（Pure Data Carrier — {@code N + Ved + Resource}）。
 *
 * @param randomBytesBase64 Base64 編碼之密碼學安全隨機位元組
 * @param lengthBytes       實際位元組長度
 * @param entropySource     熵源識別名稱
 * @param providerId        底層引擎識別名稱
 */
public record RandomBytesGeneratedResource(
        String randomBytesBase64,
        int lengthBytes,
        String entropySource,
        String providerId
) {
}
