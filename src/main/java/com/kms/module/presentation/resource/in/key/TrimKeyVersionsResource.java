package com.kms.module.presentation.resource.in.key;

/**
 * 裁剪並抹除舊版本金鑰材料請求載體（Presentation Request Resource，純資料載體）。
 *
 * @param keyRef              邏輯金鑰路徑
 * @param minAvailableVersion 最低保留可用版本號（低於此版本之舊材料將永久抹除，須 {@code >= 2}）
 */
public record TrimKeyVersionsResource(
        String keyRef,
        int minAvailableVersion
) {
}
