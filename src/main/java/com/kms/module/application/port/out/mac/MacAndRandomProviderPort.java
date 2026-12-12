package com.kms.module.application.port.out.mac;

import com.kms.module.application.shared.dto.provider.MacSignProviderResult;
import com.kms.module.application.shared.dto.provider.MacVerifyProviderResult;
import com.kms.module.application.shared.dto.provider.RandomBytesProviderResult;
import com.kms.module.application.shared.security.KeyRef;

/**
 * 底層 HMAC 計算／常數時間驗證與安全隨機數引擎驅動 Outbound Port（遵循 {@code N + Ver + Port} 命名規範）。
 */
public interface MacAndRandomProviderPort {

    /**
     * 取得底層引擎識別名稱（例如 {@code openbao} 或 {@code in-memory}）。
     *
     * @return 引擎識別名稱
     */
    String providerId();

    /**
     * 委派底層引擎計算 HMAC 標籤。
     *
     * @param keyRef HMAC 金鑰路徑
     * @param data   原始資料位元組
     * @return {@link MacSignProviderResult}
     */
    MacSignProviderResult macSign(KeyRef keyRef, byte[] data);

    /**
     * 委派底層引擎以常數時間驗證 HMAC 標籤。
     *
     * @param keyRef HMAC 金鑰路徑（可附帶版本號）
     * @param data   原始資料位元組
     * @param mac    待驗證 MAC 標籤位元組
     * @return {@link MacVerifyProviderResult}
     */
    MacVerifyProviderResult macVerify(KeyRef keyRef, byte[] data, byte[] mac);

    /**
     * 委派底層引擎產生指定長度之密碼學安全隨機位元組。
     *
     * @param lengthBytes   位元組數（8 ～ 1024）
     * @param entropySource 熵源識別（例如 {@code platform}、{@code seal}、{@code all}）
     * @return {@link RandomBytesProviderResult}
     */
    RandomBytesProviderResult generateRandomBytes(int lengthBytes, String entropySource);
}
