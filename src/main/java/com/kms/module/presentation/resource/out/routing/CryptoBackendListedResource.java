package com.kms.module.presentation.resource.out.routing;

import java.util.List;

/**
 * 已註冊多後端引擎清單回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param primaryProviderId 目前主力寫入引擎識別
 * @param backends          後端引擎清單
 * @param totalCount        符合條件之引擎總數
 */
public record CryptoBackendListedResource(
        String primaryProviderId,
        List<CryptoBackendDescriptorResource> backends,
        int totalCount
) {
}
