package com.kms.module.presentation.resource.in.key;

/**
 * 不可逆清除邏輯金鑰請求載體（Presentation Request Resource，純資料載體）。
 *
 * @param keyRef       邏輯金鑰路徑
 * @param confirmPurge 二次確認旗標（必為 {@code true} 才允許清除）
 */
public record PurgeKeyResource(
        String keyRef,
        boolean confirmPurge
) {
}
