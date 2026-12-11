package com.kms.module.presentation.resource.out.key;

/**
 * 單一金鑰版本資訊回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param version      版本號
 * @param available    是否仍可供使用
 * @param publicKeyPem 非對稱公鑰 PEM（對稱金鑰為 {@code null}）
 * @param createdAtMs  建立時間（UTC Epoch 毫秒）
 */
public record KeyVersionRetrievedResource(
        int version,
        boolean available,
        String publicKeyPem,
        long createdAtMs
) {
}
