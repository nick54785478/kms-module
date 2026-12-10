package com.kms.module.presentation.resource.in;

/**
 * 更換金鑰保險箱解封分片（Rekey）請求載體（Presentation Request Resource，純資料載體）。
 *
 * @param secretShares    新解封分片總數（1..255）
 * @param secretThreshold 新解封門檻分片數（{@code 1 <= secretThreshold <= secretShares}）
 */
public record RekeyBarrierResource(
        int secretShares,
        int secretThreshold
) {
}
