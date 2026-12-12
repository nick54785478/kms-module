package com.kms.module.presentation.resource.in.envelope;

import java.util.Map;

/**
 * 單筆信封解密請求資源載體（Pure Data Carrier — {@code V + N + Resource}）。
 *
 * @param encodedCiphertext 廠商無關之 {@code kms:v1:...} 信封密文字串
 * @param aad               解密驗證用之業務 AAD 上下文（須與加密時完全一致）
 */
public record OpenDataResource(
        String encodedCiphertext,
        Map<String, String> aad
) {
}
