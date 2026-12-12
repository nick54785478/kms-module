package com.kms.module.application.port.out.routing;

import com.kms.module.application.port.out.crypto.SymmetricCryptoProviderPort;
import com.kms.module.application.port.out.envelope.DataKeyGeneratorPort;
import com.kms.module.application.shared.dto.routing.CryptoBackendDescriptor;
import java.util.List;
import java.util.Optional;

/**
 * 多後端加密引擎路由與註冊表介面（Application Outbound Port）。
 *
 * <p>落實「雙讀單寫（Dual-Read / Single-Write）」架構：
 * <ul>
 *   <li>寫入操作（{@code encrypt} / {@code seal} / {@code sealStream}）統一導向目前主力引擎（{@code primaryProviderId}）。</li>
 *   <li>讀取操作（{@code decrypt} / {@code open} / {@code openStream}）依據 {@code kms:v1:...} 標頭內建之
 *       {@code providerId} 自動路由回原加密引擎，確保切換引擎或跨後端遷移期間服務零停機。</li>
 * </ul>
 */
public interface CryptoBackendRouterPort {

    /**
     * 取得目前主力寫入後端引擎識別名稱。
     *
     * @return 主力引擎識別（例如 {@code openbao}、{@code in-memory}）
     */
    String primaryProviderId();

    /**
     * 列出所有已註冊之後端引擎描述資訊（含健康探測結果與保護等級）。
     *
     * @return 後端引擎描述清單
     */
    List<CryptoBackendDescriptor> listBackends();

    /**
     * 依 {@code providerId} 查詢已註冊之後端引擎描述資訊。
     *
     * @param providerId 引擎識別名稱
     * @return 若已註冊回傳描述資訊，否則回傳 {@link Optional#empty()}
     */
    Optional<CryptoBackendDescriptor> findBackend(String providerId);

    /**
     * 動態切換主力寫入後端引擎（不影響既有舊後端密文之讀取）。
     *
     * @param targetProviderId 欲設為新主力之後端引擎識別
     * @return 切換前之原主力後端引擎識別
     * @throws com.kms.module.application.shared.exception.ProviderNotFoundException 若目標引擎尚未註冊
     */
    String switchPrimaryProvider(String targetProviderId);

    /**
     * 取得目前主力寫入引擎之對稱加解密驅動 Port。
     *
     * @return 主力 {@link SymmetricCryptoProviderPort}
     */
    SymmetricCryptoProviderPort requirePrimarySymmetricProvider();

    /**
     * 依指定 {@code providerId} 取得對應之對稱加解密驅動 Port（用於雙讀路由與跨後端遷移）。
     *
     * @param providerId 來源或目標引擎識別
     * @return 對應之 {@link SymmetricCryptoProviderPort}
     * @throws com.kms.module.application.shared.exception.ProviderNotFoundException 若查無對應引擎
     */
    SymmetricCryptoProviderPort requireSymmetricProvider(String providerId);

    /**
     * 取得目前主力寫入引擎之 DataKey（信封加解密）驅動 Port。
     *
     * @return 主力 {@link DataKeyGeneratorPort}
     */
    DataKeyGeneratorPort requirePrimaryDataKeyProvider();

    /**
     * 依指定 {@code providerId} 取得對應之 DataKey（信封加解密）驅動 Port。
     *
     * @param providerId 來源或目標引擎識別
     * @return 對應之 {@link DataKeyGeneratorPort}
     * @throws com.kms.module.application.shared.exception.ProviderNotFoundException 若查無對應引擎
     */
    DataKeyGeneratorPort requireDataKeyProvider(String providerId);
}
