package com.kms.module.application.shared.dto.barrier;

/**
 * 保險箱封存鎖定結果 DTO（純資料載體）。
 *
 * @param status        封存後之保險箱狀態（固定為 {@link BarrierStatus#SEALED}）
 * @param cachesCleared 本次封存是否已同步聯動清零所有本地 DEK / 公鑰快取
 */
public record BarrierSealedResult(
        BarrierStatus status,
        boolean cachesCleared
) {
}
