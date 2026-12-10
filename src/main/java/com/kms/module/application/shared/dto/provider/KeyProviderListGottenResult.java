package com.kms.module.application.shared.dto.provider;

import java.util.List;

/**
 * Outbound Port ({@code KeyLifecycleProviderPort}) 回傳之金鑰路徑清單載體（純資料載體）。
 *
 * @param keyRefs    符合條件之正規化邏輯金鑰路徑清單
 * @param providerId 底層引擎識別
 */
public record KeyProviderListGottenResult(
        List<String> keyRefs,
        String providerId
) {
}
