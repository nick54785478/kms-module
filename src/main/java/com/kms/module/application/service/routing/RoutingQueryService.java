package com.kms.module.application.service.routing;

import com.kms.module.application.assembler.RoutingResultAssembler;
import com.kms.module.application.port.in.routing.ListCryptoBackendsUseCase;
import com.kms.module.application.port.out.routing.CryptoBackendRouterPort;
import com.kms.module.application.shared.dto.routing.CryptoBackendDescriptor;
import com.kms.module.application.shared.query.routing.ListCryptoBackendsQuery;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.application.shared.view.routing.CryptoBackendSearchedView;
import java.util.List;
import java.util.Objects;

/**
 * 多後端加密引擎查詢應用服務（CQRS Query Service）。
 *
 * <p>實作 {@link ListCryptoBackendsUseCase}，提供已註冊後端引擎清單、保護等級與即時健康探測狀態查詢。
 */
public class RoutingQueryService implements ListCryptoBackendsUseCase {

    private final CryptoBackendRouterPort routerPort;
    private final RoutingResultAssembler assembler;

    /**
     * 建立多後端查詢應用服務。
     *
     * @param routerPort 多後端路由器 Outbound Port
     * @param assembler  路由結果組裝器
     */
    public RoutingQueryService(CryptoBackendRouterPort routerPort, RoutingResultAssembler assembler) {
        this.routerPort = Objects.requireNonNull(routerPort, "routerPort must not be null");
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
    }

    /**
     * 查詢目前路由器中所有已註冊之加密後端引擎清單、即時健康狀態與目前主力後端代號。
     *
     * <p>支援依 {@link ProtectionLevel}（如 {@code SOFTWARE}／{@code HSM}／{@code EXTERNAL}）選填過濾。
     *
     * @param query 後端列表查詢條件（為 {@code null} 或未指定過濾條件時回傳全部已註冊後端）
     * @return {@link CryptoBackendSearchedView}（含目前主力 Provider 代號與符合條件之後端描述清單）
     */
    @Override
    public CryptoBackendSearchedView listBackends(ListCryptoBackendsQuery query) {
        ProtectionLevel filter = (query == null) ? null : query.protectionLevelFilter();
        List<CryptoBackendDescriptor> all = routerPort.listBackends();
        // 若指定保護等級過濾條件則僅保留相符後端，否則回傳完整清單
        List<CryptoBackendDescriptor> filtered = (filter == null)
                ? all
                : all.stream().filter(b -> b.protectionLevel() == filter).toList();
        return assembler.toSearchedView(routerPort.primaryProviderId(), filtered);
    }
}
