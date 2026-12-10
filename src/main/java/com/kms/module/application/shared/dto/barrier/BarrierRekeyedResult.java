package com.kms.module.application.shared.dto.barrier;

import com.kms.module.application.shared.security.SecretBytes;
import java.util.List;

/**
 * 保險箱更換解封分片（Rekey）完成結果 DTO（純資料載體）。
 *
 * @param status          Rekey 後之保險箱狀態（維持 {@link BarrierStatus#UNSEALED}）
 * @param newUnsealShares 新產出之解封分片清單（舊分片立即失效）
 * @param threshold       新解封門檻數
 * @param totalShares     新分片總數
 */
public record BarrierRekeyedResult(
        BarrierStatus status,
        List<SecretBytes> newUnsealShares,
        int threshold,
        int totalShares
) {
}
