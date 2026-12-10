package com.kms.module.application.shared.dto.provider;

import com.kms.module.application.shared.dto.barrier.BarrierStatus;
import com.kms.module.application.shared.security.SecretBytes;
import java.util.List;

/**
 * Outbound Port ({@code BarrierProviderPort}) 回傳之初始化結果載體（純資料載體，無框架相依）。
 *
 * @param status           初始化後狀態
 * @param unsealShares     解封分片清單
 * @param initialRootToken 初始 Root Token
 */
public record BarrierProviderInitializedResult(
        BarrierStatus status,
        List<SecretBytes> unsealShares,
        SecretBytes initialRootToken
) {
}
