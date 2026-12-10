package com.kms.module.application.shared.dto.provider;

import com.kms.module.application.shared.dto.barrier.BarrierStatus;
import com.kms.module.application.shared.security.SecretBytes;
import java.util.List;

/**
 * Outbound Port ({@code BarrierProviderPort}) 回傳之 Rekey 結果載體（純資料載體，無框架相依）。
 *
 * @param status          Rekey 後狀態
 * @param newUnsealShares 新解封分片清單
 * @param threshold       新解封門檻數
 * @param totalShares     新分片總數
 */
public record BarrierProviderRekeyedResult(
        BarrierStatus status,
        List<SecretBytes> newUnsealShares,
        int threshold,
        int totalShares
) {
}
