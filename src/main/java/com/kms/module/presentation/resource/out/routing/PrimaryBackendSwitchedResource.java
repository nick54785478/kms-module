package com.kms.module.presentation.resource.out.routing;

/**
 * 切換主力寫入後端引擎回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param previousProviderId 切換前之主力寫入引擎識別
 * @param currentProviderId  切換後之主力寫入引擎識別
 * @param cachesCleared      是否已同步清零本地安全快取
 */
public record PrimaryBackendSwitchedResource(
        String previousProviderId,
        String currentProviderId,
        boolean cachesCleared
) {
}
