package com.kms.module.presentation.resource.in;

/**
 * 初始化金鑰保險箱請求載體（Presentation Request Resource，純資料載體）。
 *
 * @param secretShares    要產生之解封分片總數（1..255）
 * @param secretThreshold 解封門檻分片數（{@code 1 <= secretThreshold <= secretShares}）
 */
public record InitializeBarrierResource(
        int secretShares,
        int secretThreshold
) {
}
