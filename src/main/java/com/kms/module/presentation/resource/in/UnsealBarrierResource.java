package com.kms.module.presentation.resource.in;

/**
 * 解封金鑰保險箱請求載體（Presentation Request Resource，純資料載體）。
 *
 * @param keyShare 單份解封分片字串
 */
public record UnsealBarrierResource(
        String keyShare
) {
}
