package com.kms.module.infrastructure.openbao.client;

import com.kms.module.application.shared.dto.provider.MacSignProviderResult;
import com.kms.module.application.shared.dto.provider.MacVerifyProviderResult;
import com.kms.module.application.shared.dto.provider.RandomBytesProviderResult;
import com.kms.module.application.shared.security.KeyRef;

/**
 * OpenBao Transit HMAC 計算／驗證與安全隨機數 API 內部客戶端介面。
 */
public interface OpenBaoTransitMacClient {

    /**
     * 呼叫 OpenBao Transit {@code POST /v1/{mount}/hmac/:name/:algorithm} 計算 HMAC。
     *
     * @param keyRef HMAC 金鑰邏輯路徑
     * @param data   原始資料位元組
     * @return {@link MacSignProviderResult}
     */
    MacSignProviderResult macSign(KeyRef keyRef, byte[] data);

    /**
     * 呼叫 OpenBao Transit {@code POST /v1/{mount}/verify/:name/:algorithm} 驗證 HMAC。
     *
     * @param keyRef HMAC 金鑰邏輯路徑（可附帶版本號）
     * @param data   原始資料位元組
     * @param mac    待驗證 MAC 標籤位元組
     * @return {@link MacVerifyProviderResult}
     */
    MacVerifyProviderResult macVerify(KeyRef keyRef, byte[] data, byte[] mac);

    /**
     * 呼叫 OpenBao Transit {@code POST /v1/{mount}/random/:source/:bytes} 產生密碼學安全隨機數。
     *
     * @param lengthBytes   位元組數（8 ～ 1024）
     * @param entropySource 熵源（{@code platform}、{@code seal} 或 {@code all}）
     * @return {@link RandomBytesProviderResult}
     */
    RandomBytesProviderResult generateRandomBytes(int lengthBytes, String entropySource);
}
