package com.kms.module.infrastructure.adapter.clock;

import com.kms.module.application.port.out.clock.ClockProviderPort;
import java.time.Clock;
import java.util.Objects;

/**
 * 系統 UTC 時間來源適配器（Outbound Adapter）。
 *
 * <p>實作 {@link ClockProviderPort}，預設使用 {@link Clock#systemUTC()}。
 */
public class SystemClockProviderAdapter implements ClockProviderPort {

    private final Clock clock;

    /**
     * 建立使用預設 UTC 系統時鐘的適配器。
     */
    public SystemClockProviderAdapter() {
        this(Clock.systemUTC());
    }

    /**
     * 建立使用指定 {@link Clock} 的適配器。
     *
     * @param clock Java 時間來源
     */
    public SystemClockProviderAdapter(Clock clock) {
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public long nowEpochMillis() {
        return clock.millis();
    }
}
