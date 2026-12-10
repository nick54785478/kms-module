package com.kms.module.application.shared.view.key;

import java.util.List;

/**
 * 查詢金鑰清單之唯讀投影視圖（CQRS Read Projection View）。
 *
 * @param keyRefs    符合條件之邏輯金鑰路徑清單
 * @param totalCount 總筆數
 * @param providerId 底層引擎識別
 */
public record KeyMaterialSearchedView(
        List<String> keyRefs,
        int totalCount,
        String providerId
) {
}
