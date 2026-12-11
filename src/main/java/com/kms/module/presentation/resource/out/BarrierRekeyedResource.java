package com.kms.module.presentation.resource.out;

import java.util.List;

/**
 * 金鑰保險箱更換解封分片（Rekey）回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param status          Rekey 後之保險箱狀態名稱
 * @param newUnsealShares 新產出之解封分片字串清單
 * @param threshold       新解封門檻分片數
 * @param totalShares     新分片總數
 */
public record BarrierRekeyedResource(
        String status,
        List<String> newUnsealShares,
        int threshold,
        int totalShares
) {
}
