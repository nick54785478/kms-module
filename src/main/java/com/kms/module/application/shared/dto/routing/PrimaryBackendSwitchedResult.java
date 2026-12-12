package com.kms.module.application.shared.dto.routing;

/**
 * 切換主力寫入後端引擎結果 DTO（純資料載體）。
 *
 * @param previousProviderId 切換前之主力寫入引擎識別
 * @param currentProviderId  切換後之主力寫入引擎識別
 * @param cachesCleared      是否已同步清零本地安全快取
 */
public record PrimaryBackendSwitchedResult(
        String previousProviderId,
        String currentProviderId,
        boolean cachesCleared
) {
}
