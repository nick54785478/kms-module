package com.kms.module.presentation.resource.in.routing;

/**
 * 切換主力寫入後端引擎請求載體（Presentation Request Resource，純資料載體）。
 *
 * @param targetProviderId 欲切換為新主力寫入目標之後端引擎識別（例如 {@code openbao}、{@code in-memory}）
 */
public record SwitchPrimaryBackendResource(String targetProviderId) {
}
