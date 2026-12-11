package com.kms.module.presentation.resource.out.key;

import java.util.List;

/**
 * 查詢邏輯金鑰清單回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param keyRefs    符合條件之邏輯金鑰路徑清單
 * @param totalCount 總筆數
 * @param providerId 底層引擎識別
 */
public record KeyMaterialListedResource(
        List<String> keyRefs,
        int totalCount,
        String providerId
) {
}
