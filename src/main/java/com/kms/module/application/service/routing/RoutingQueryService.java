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
     * {@inheritDoc}
     */
    @Override
    public CryptoBackendSearchedView listBackends(ListCryptoBackendsQuery query) {
        ProtectionLevel filter = (query == null) ? null : query.protectionLevelFilter();
        List<CryptoBackendDescriptor> all = routerPort.listBackends();
        List<CryptoBackendDescriptor> filtered = (filter == null)
                ? all
                : all.stream().filter(b -> b.protectionLevel() == filter).toList();
        return assembler.toSearchedView(routerPort.primaryProviderId(), filtered);
    }
}
