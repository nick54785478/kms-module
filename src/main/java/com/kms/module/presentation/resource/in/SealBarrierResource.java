package com.kms.module.presentation.resource.in;

/**
 * 封存鎖定金鑰保險箱請求載體（Presentation Request Resource，純資料載體）。
 *
 * @param reason 選填之封存原因（僅供稽核辨識，不得包含機密資料）
 */
public record SealBarrierResource(
        String reason
) {
}
