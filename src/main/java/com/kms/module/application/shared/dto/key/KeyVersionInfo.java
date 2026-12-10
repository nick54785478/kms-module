package com.kms.module.application.shared.dto.key;

/**
 * 單一金鑰版本中繼資料（純資料載體，絕不含私鑰或對稱金鑰明文）。
 *
 * @param version      版本號（>= 1）
 * @param available    此版本金鑰材料是否仍可供使用（裁剪或低於門檻則為 {@code false}）
 * @param publicKeyPem 若為非對稱金鑰則提供 X.509 PEM 公鑰，對稱金鑰為 {@code null}
 * @param createdAtMs  版本建立時間（UTC Epoch 毫秒）
 */
public record KeyVersionInfo(
        int version,
        boolean available,
        String publicKeyPem,
        long createdAtMs
) {
}
