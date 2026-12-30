package com.kms.module.infrastructure.adapter.routing;

import com.kms.module.application.port.out.routing.ResilientCallExecutorPort;
import com.kms.module.application.shared.exception.KmsEngineUnavailableException;
import com.kms.module.application.shared.exception.KmsException;
import com.kms.module.application.shared.security.ResiliencePolicy;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * 基於指數退避（Exponential Backoff + Jitter）與單次呼叫逾時控制之容錯執行器適配器（Outbound Adapter）。
 *
 * <p>專為 OpenBao 或遠端雲端 KMS／HSM 網路呼叫設計：
 * <ul>
 *   <li><strong>精準重試</strong>：僅針對 {@link KmsException#isRetryable()} 為 {@code true}（例如
 *       {@code ENGINE_UNAVAILABLE}、網路逾時、HTTP 502/503/504）執行退避重試；確定性錯誤
 *       （{@code BARRIER_SEALED}、{@code INTEGRITY_CHECK_FAILED}、{@code KEY_NOT_FOUND} 等）一律 0 重試立即返回。</li>
 *   <li><strong>逾時護欄</strong>：當 {@code timeoutMs > 0} 時透過 JDK 21 虛擬執行緒（Virtual Threads）強制逾時中斷，
 *       防止遠端網路掛起耗盡宿主執行緒池。</li>
 * </ul>
 */
public class ResilientCallExecutorAdapter implements ResilientCallExecutorPort, AutoCloseable {

    private static final Logger LOGGER = LoggerFactory.getLogger(ResilientCallExecutorAdapter.class);

    private final ResiliencePolicy policy;
    private final ExecutorService callExecutor;
    private final boolean ownsExecutor;

    /**
     * 以指定 {@link ResiliencePolicy} 建立容錯執行器適配器（預設啟用 JDK 21 虛擬執行緒執行逾時保護）。
     *
     * @param policy 容錯與重試策略
     */
    public ResilientCallExecutorAdapter(ResiliencePolicy policy) {
        this(policy, Executors.newVirtualThreadPerTaskExecutor(), true);
    }

    /**
     * 以指定策略與外部執行緒池建立容錯執行器適配器。
     *
     * @param policy       容錯與重試策略
     * @param callExecutor 執行遠端呼叫之執行緒池
     * @param ownsExecutor 關閉時是否一併關閉執行緒池
     */
    public ResilientCallExecutorAdapter(
            ResiliencePolicy policy,
            ExecutorService callExecutor,
            boolean ownsExecutor
    ) {
        this.policy = Objects.requireNonNull(policy, "policy must not be null");
        this.callExecutor = Objects.requireNonNull(callExecutor, "callExecutor must not be null");
        this.ownsExecutor = ownsExecutor;
    }

    /**
     * 建立不重試、不設逾時之直通執行器（供單元測試或記憶體引擎使用）。
     *
     * @return 直通 {@link ResilientCallExecutorPort}
     */
    public static ResilientCallExecutorPort passThrough() {
        return new ResilientCallExecutorPort() {
            @Override
            public <T> T execute(String operationName, Supplier<T> action) {
                return action.get();
            }
        };
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public <T> T execute(String operationName, Supplier<T> action) {
        Objects.requireNonNull(action, "action must not be null");
        if (!policy.enabled()) {
            return action.get();
        }

        int maxAttempts = policy.maxAttempts();
        RuntimeException lastException = null;

        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            try {
                return invokeWithTimeout(operationName, action);
            } catch (KmsException ex) {
                if (!ex.isRetryable() || attempt >= maxAttempts) {
                    throw ex;
                }
                lastException = ex;
                long delayMs = computeBackoffMs(attempt);
                LOGGER.warn(
                        "Transient KMS failure on '{}' (attempt {}/{}, errorCode={}); retrying after {} ms",
                        operationName,
                        attempt,
                        maxAttempts,
                        ex.getErrorCode(),
                        delayMs
                );
                sleepQuietly(delayMs, operationName, ex);
            }
        }
        throw lastException;
    }

    /**
     * 優雅關閉內部虛擬執行緒執行器。
     */
    @Override
    public void close() {
        if (ownsExecutor) {
            callExecutor.shutdownNow();
        }
    }

    private <T> T invokeWithTimeout(String operationName, Supplier<T> action) {
        if (policy.timeoutMs() <= 0) {
            return action.get();
        }
        CompletableFuture<T> future = CompletableFuture.supplyAsync(action, callExecutor);
        try {
            return future.get(policy.timeoutMs(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException ex) {
            future.cancel(true);
            throw new KmsEngineUnavailableException(
                    "KMS backend call timed out after " + policy.timeoutMs() + " ms for operation: " + operationName,
                    ex
            );
        } catch (InterruptedException ex) {
            future.cancel(true);
            Thread.currentThread().interrupt();
            throw new KmsEngineUnavailableException(
                    "KMS backend call interrupted for operation: " + operationName,
                    ex
            );
        } catch (ExecutionException | CompletionException ex) {
            Throwable cause = ex.getCause();
            if (cause instanceof RuntimeException runtimeException) {
                throw runtimeException;
            }
            if (cause instanceof Error error) {
                throw error;
            }
            throw new KmsEngineUnavailableException(
                    "KMS backend call failed for operation: " + operationName,
                    cause
            );
        }
    }

    private long computeBackoffMs(int attempt) {
        long base = policy.initialBackoffMs();
        if (base <= 0) {
            return 0L;
        }
        long shift = Math.min(attempt - 1, 20);
        long expDelay = Math.min(policy.maxBackoffMs(), base * (1L << shift));
        double jitter = policy.jitterFactor();
        if (jitter <= 0.0d) {
            return expDelay;
        }
        double factor = 1.0d + ThreadLocalRandom.current().nextDouble(-jitter, jitter);
        return Math.max(0L, Math.round(expDelay * factor));
    }

    private void sleepQuietly(long delayMs, String operationName, RuntimeException cause) {
        if (delayMs <= 0) {
            return;
        }
        try {
            Thread.sleep(delayMs);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new KmsEngineUnavailableException(
                    "Retry backoff interrupted for operation: " + operationName,
                    cause
            );
        }
    }
}
