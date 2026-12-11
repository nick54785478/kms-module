package com.kms.module.presentation.resource.out;

/**
 * 金鑰保險箱封存操作回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param status        封存後之保險箱狀態名稱（{@code SEALED}）
 * @param cachesCleared 是否已同步聯動清零所有本地安全快取
 */
public record BarrierSealedResource(
        String status,
        boolean cachesCleared
) {
}
