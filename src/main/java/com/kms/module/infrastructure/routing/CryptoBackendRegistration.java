package com.kms.module.infrastructure.routing;

import com.kms.module.application.port.out.crypto.SymmetricCryptoProviderPort;
import com.kms.module.application.port.out.envelope.DataKeyGeneratorPort;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.ProtectionLevel;
import java.util.List;
import java.util.Objects;
import java.util.function.BooleanSupplier;

/**
 * 單一 KMS 後端引擎註冊記述體（供 {@code MultiBackendCryptoRouterAdapter} 統一管理多後端）。
 *
 * <p>宿主系統可自行實作並註冊額外之 {@link CryptoBackendRegistration} Spring Bean
 * （例如 {@code pkcs11}、{@code gcp-kms} 或 {@code remote} 微服務客戶端），即可自動納入雙讀單寫路由與跨後端遷移體系。
 *
 * @param providerId          後端引擎唯一識別名稱
 * @param displayName         引擎可讀顯示名稱
 * @param protectionLevel     保護等級（{@code SOFTWARE} / {@code HSM} / {@code EXTERNAL}）
 * @param supportedAlgorithms 支援演算法清單
 * @param symmetricProvider   選填之對稱加解密驅動 Port
 * @param dataKeyProvider     選填之信封 DataKey 驅動 Port
 * @param healthProbe         健康探測回呼（拋出例外視為不健康）
 */
public record CryptoBackendRegistration(
        String providerId,
        String displayName,
        ProtectionLevel protectionLevel,
        List<KeyAlgorithm> supportedAlgorithms,
        SymmetricCryptoProviderPort symmetricProvider,
        DataKeyGeneratorPort dataKeyProvider,
        BooleanSupplier healthProbe
) {

    /**
     * 建構期驗證必要欄位並防禦性複製演算法清單。
     */
    public CryptoBackendRegistration {
        if (providerId == null || providerId.isBlank()) {
            throw new IllegalArgumentException("providerId must not be null or blank");
        }
        providerId = providerId.trim();
        displayName = (displayName == null || displayName.isBlank()) ? providerId : displayName.trim();
        protectionLevel = Objects.requireNonNull(protectionLevel, "protectionLevel must not be null");
        supportedAlgorithms = (supportedAlgorithms == null) ? List.of() : List.copyOf(supportedAlgorithms);
        healthProbe = (healthProbe == null) ? () -> true : healthProbe;
    }

    /**
     * 安全探測此後端是否健康（任何例外皆收斂為 {@code false}）。
     *
     * @return {@code true} 表示健康可用
     */
    public boolean probeHealthy() {
        try {
            return healthProbe.getAsBoolean();
        } catch (RuntimeException ex) {
            return false;
        }
    }
}
