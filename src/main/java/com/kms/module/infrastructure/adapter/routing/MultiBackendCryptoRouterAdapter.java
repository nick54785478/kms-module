package com.kms.module.infrastructure.adapter.routing;

import com.kms.module.application.port.out.crypto.SymmetricCryptoProviderPort;
import com.kms.module.application.port.out.envelope.DataKeyGeneratorPort;
import com.kms.module.application.port.out.routing.CryptoBackendRouterPort;
import com.kms.module.application.shared.dto.routing.CryptoBackendDescriptor;
import com.kms.module.application.shared.exception.ProviderNotFoundException;
import com.kms.module.infrastructure.routing.CryptoBackendRegistration;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;

/**
 * 多後端加密引擎雙讀單寫路由器適配器（Outbound Adapter）。
 *
 * <p>集中管理所有已註冊之後端引擎（如 {@code openbao}、{@code in-memory} 及任何選配之
 * {@code pkcs11}／{@code gcp-kms}／{@code remote} 引擎），支援：
 * <ul>
 *   <li>執行期無鎖切換主力寫入後端（{@link #switchPrimaryProvider(String)}）。</li>
 *   <li>讀取操作依據密文內建 {@code providerId} 精準路由回來源後端，實現零停機雙讀單寫遷移。</li>
 * </ul>
 */
public class MultiBackendCryptoRouterAdapter implements CryptoBackendRouterPort {

    private final Map<String, CryptoBackendRegistration> registry = new ConcurrentHashMap<>();
    private final AtomicReference<String> primaryProviderId = new AtomicReference<>();

    /**
     * 建立多後端路由器適配器。
     *
     * @param registrations     已註冊之後端引擎清單（不可為空）
     * @param initialPrimaryId  初始主力寫入引擎識別（必須存在於清單內）
     */
    public MultiBackendCryptoRouterAdapter(
            List<CryptoBackendRegistration> registrations,
            String initialPrimaryId
    ) {
        Objects.requireNonNull(registrations, "registrations must not be null");
        if (registrations.isEmpty()) {
            throw new IllegalArgumentException("At least one CryptoBackendRegistration must be provided");
        }
        for (CryptoBackendRegistration reg : registrations) {
            Objects.requireNonNull(reg, "registration entry must not be null");
            registry.put(reg.providerId(), reg);
        }
        String resolvedPrimary = (initialPrimaryId == null || initialPrimaryId.isBlank())
                ? registrations.get(0).providerId()
                : initialPrimaryId.trim();
        if (!registry.containsKey(resolvedPrimary)) {
            throw new ProviderNotFoundException(
                    "Initial primary provider '" + resolvedPrimary + "' is not registered in KMS router"
            );
        }
        this.primaryProviderId.set(resolvedPrimary);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public String primaryProviderId() {
        return primaryProviderId.get();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public List<CryptoBackendDescriptor> listBackends() {
        String currentPrimary = primaryProviderId.get();
        return registry.values().stream()
                .sorted(Comparator.comparing(CryptoBackendRegistration::providerId))
                .map(reg -> toDescriptor(reg, currentPrimary))
                .toList();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public Optional<CryptoBackendDescriptor> findBackend(String providerId) {
        if (providerId == null || providerId.isBlank()) {
            return Optional.empty();
        }
        CryptoBackendRegistration reg = registry.get(providerId.trim());
        if (reg == null) {
            return Optional.empty();
        }
        return Optional.of(toDescriptor(reg, primaryProviderId.get()));
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public String switchPrimaryProvider(String targetProviderId) {
        if (targetProviderId == null || targetProviderId.isBlank()) {
            throw new ProviderNotFoundException("Target providerId must not be null or blank");
        }
        String normalized = targetProviderId.trim();
        if (!registry.containsKey(normalized)) {
            throw new ProviderNotFoundException("KMS backend provider is not registered: " + normalized);
        }
        return primaryProviderId.getAndSet(normalized);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public SymmetricCryptoProviderPort requirePrimarySymmetricProvider() {
        return requireSymmetricProvider(primaryProviderId.get());
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public SymmetricCryptoProviderPort requireSymmetricProvider(String providerId) {
        CryptoBackendRegistration reg = requireRegistration(providerId);
        if (reg.symmetricProvider() == null) {
            throw new ProviderNotFoundException(
                    "Registered backend '" + reg.providerId() + "' does not support symmetric encryption"
            );
        }
        return reg.symmetricProvider();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public DataKeyGeneratorPort requirePrimaryDataKeyProvider() {
        return requireDataKeyProvider(primaryProviderId.get());
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public DataKeyGeneratorPort requireDataKeyProvider(String providerId) {
        CryptoBackendRegistration reg = requireRegistration(providerId);
        if (reg.dataKeyProvider() == null) {
            throw new ProviderNotFoundException(
                    "Registered backend '" + reg.providerId() + "' does not support envelope DataKey operations"
            );
        }
        return reg.dataKeyProvider();
    }

    private CryptoBackendRegistration requireRegistration(String providerId) {
        if (providerId == null || providerId.isBlank()) {
            throw new ProviderNotFoundException("providerId must not be null or blank");
        }
        CryptoBackendRegistration reg = registry.get(providerId.trim());
        if (reg == null) {
            throw new ProviderNotFoundException("KMS backend provider is not registered: " + providerId.trim());
        }
        return reg;
    }

    private CryptoBackendDescriptor toDescriptor(CryptoBackendRegistration reg, String currentPrimary) {
        boolean nativeAadRewrap = reg.symmetricProvider() != null
                && reg.symmetricProvider().supportsNativeAadRewrap();
        return new CryptoBackendDescriptor(
                reg.providerId(),
                reg.displayName(),
                reg.protectionLevel(),
                reg.providerId().equals(currentPrimary),
                nativeAadRewrap,
                reg.supportedAlgorithms(),
                reg.probeHealthy()
        );
    }
}
