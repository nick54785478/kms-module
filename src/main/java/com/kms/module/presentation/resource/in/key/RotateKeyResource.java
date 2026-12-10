package com.kms.module.presentation.resource.in.key;

/**
 * 輪換金鑰版本請求載體（Presentation Request Resource，純資料載體）。
 *
 * @param keyRef 邏輯金鑰路徑
 */
public record RotateKeyResource(String keyRef) {
}
