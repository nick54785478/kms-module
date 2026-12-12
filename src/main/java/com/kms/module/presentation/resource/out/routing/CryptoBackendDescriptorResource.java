package com.kms.module.presentation.resource.out.routing;

import java.util.List;

/**
 * 單一已註冊 KMS 後端引擎描述回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param providerId              引擎唯一識別名稱
 * @param displayName             引擎顯示名稱
 * @param protectionLevel         金鑰保護等級（{@code SOFTWARE} / {@code HSM} / {@code EXTERNAL}）
 * @param primary                 是否為目前主力寫入引擎
 * @param supportsNativeAadRewrap 是否支援原生帶 AAD 之無明文重加密
 * @param supportedAlgorithms     支援之演算法清單
 * @param healthy                 即時健康探測狀態
 */
public record CryptoBackendDescriptorResource(
        String providerId,
        String displayName,
        String protectionLevel,
        boolean primary,
        boolean supportsNativeAadRewrap,
        List<String> supportedAlgorithms,
        boolean healthy
) {
}
