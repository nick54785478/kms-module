package com.kms.module.presentation.resource.in.crypto;

import java.util.Map;

/**
 * 直接對稱解密請求資源載體（Pure Data Carrier — {@code V + N + Resource}）。
 *
 * @param encodedCiphertext 廠商無關之 {@code kms:v1:...} 標準密文字串
 * @param aad               解密驗證用之 AEAD 上下文（須與加密時完全一致）
 */
public record DecryptDataResource(
        String encodedCiphertext,
        Map<String, String> aad
) {
}
