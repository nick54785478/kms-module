package com.kms.module.application.shared.view.routing;

import com.kms.module.application.shared.dto.routing.CryptoBackendDescriptor;
import java.util.List;

/**
 * 查詢已註冊多後端引擎清單投影視圖（CQRS Query View Projection，純資料載體）。
 *
 * @param primaryProviderId 目前主力寫入引擎識別
 * @param backends          已註冊後端引擎描述清單
 * @param totalCount        符合條件之引擎總數
 */
public record CryptoBackendSearchedView(
        String primaryProviderId,
        List<CryptoBackendDescriptor> backends,
        int totalCount
) {
}
