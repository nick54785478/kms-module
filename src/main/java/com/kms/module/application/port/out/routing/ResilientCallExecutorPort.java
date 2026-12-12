package com.kms.module.application.port.out.routing;

import java.util.function.Supplier;

/**
 * 遠端引擎容錯執行器介面（Application Outbound Port）。
 *
 * <p>針對 OpenBao 或外部雲端 KMS / HSM 網路呼叫提供逾時控制與精準退避重試：
 * 僅對可重試之暫時性錯誤（{@code KmsException.isRetryable() == true}，例如 {@code ENGINE_UNAVAILABLE}）
 * 執行指數退避＋Jitter 重試；對確定性錯誤（如 {@code BARRIER_SEALED}、{@code INTEGRITY_CHECK_FAILED}、
 * {@code KEY_NOT_FOUND} 等）維持 0 重試立即返回。
 */
public interface ResilientCallExecutorPort {

    /**
     * 以容錯保護執行指定操作並回傳結果。
     *
     * @param operationName 操作名稱（供紀錄與除錯辨識）
     * @param action        實際待執行之底層呼叫
     * @param <T>           回傳型別
     * @return 操作結果
     */
    <T> T execute(String operationName, Supplier<T> action);

    /**
     * 以容錯保護執行無回傳值操作。
     *
     * @param operationName 操作名稱
     * @param action        實際待執行之底層呼叫
     */
    default void executeVoid(String operationName, Runnable action) {
        execute(operationName, () -> {
            action.run();
            return null;
        });
    }
}
