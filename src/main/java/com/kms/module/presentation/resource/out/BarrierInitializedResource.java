package com.kms.module.presentation.resource.out;

import java.util.List;

/**
 * 金鑰保險箱初始化完成回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param status           初始化後之保險箱狀態名稱
 * @param unsealShares     一次性產出之解封分片字串清單
 * @param initialRootToken 一次性產出之初始 Root Token 字串
 */
public record BarrierInitializedResource(
        String status,
        List<String> unsealShares,
        String initialRootToken
) {
}
