package com.kms.module.application.shared.dto.routing;

import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.ProtectionLevel;
import java.util.List;

/**
 * 已註冊 KMS 後端引擎描述資訊 DTO（純資料載體）。
 *
 * @param providerId              引擎唯一識別名稱（例如 {@code openbao}、{@code in-memory}、{@code pkcs11}、{@code gcp-kms}）
 * @param displayName             引擎可讀名稱
 * @param protectionLevel         金鑰保護等級（{@code SOFTWARE} / {@code HSM} / {@code EXTERNAL}）
 * @param primary                 是否為目前主力寫入引擎
 * @param supportsNativeAadRewrap 是否支援原生帶 AAD 之無明文重加密
 * @param supportedAlgorithms     支援之密碼學演算法清單
 * @param healthy                 目前健康狀態探測結果
 */
public record CryptoBackendDescriptor(
        String providerId,
        String displayName,
        ProtectionLevel protectionLevel,
        boolean primary,
        boolean supportsNativeAadRewrap,
        List<KeyAlgorithm> supportedAlgorithms,
        boolean healthy
) {
}
