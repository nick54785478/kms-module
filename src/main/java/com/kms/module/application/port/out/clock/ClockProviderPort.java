package com.kms.module.application.port.out.clock;

/**
 * 時間來源提供者之 Outbound Port（遵循 {@code N + Ver + Port} 命名規範）。
 *
 * <p>
 * 將系統時間抽象化，以便在單元測試中注入可控時間源並精確驗證耗時與過期行為。
 */
public interface ClockProviderPort {

    /**
     * 取得目前 UTC Epoch 毫秒時間戳。
     *
     * @return UTC Epoch 毫秒值
     */
    long nowEpochMillis();
}
