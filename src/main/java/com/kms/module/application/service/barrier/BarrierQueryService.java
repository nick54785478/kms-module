package com.kms.module.application.service.barrier;

import com.kms.module.application.assembler.BarrierResultAssembler;
import com.kms.module.application.shared.dto.provider.BarrierProviderStatusGottenResult;
import com.kms.module.application.port.in.barrier.GetBarrierStatusUseCase;
import com.kms.module.application.port.out.barrier.BarrierProviderPort;
import com.kms.module.application.shared.query.barrier.GetBarrierStatusQuery;
import com.kms.module.application.shared.view.barrier.BarrierStatusGottenView;
import java.util.Objects;

/**
 * 金鑰保險箱查詢應用服務（CQRS Query Service）。
 *
 * <p>實作 {@link GetBarrierStatusUseCase}，提供無副作用的保險箱狀態與解封進度查詢。
 */
public class BarrierQueryService implements GetBarrierStatusUseCase {

    private final BarrierProviderPort barrierProviderPort;
    private final BarrierResultAssembler assembler;

    /**
     * 建立保險箱查詢應用服務實例。
     *
     * @param barrierProviderPort 底層保險箱驅動 Port
     * @param assembler           結果組裝器
     */
    public BarrierQueryService(
            BarrierProviderPort barrierProviderPort,
            BarrierResultAssembler assembler
    ) {
        this.barrierProviderPort = Objects.requireNonNull(barrierProviderPort, "barrierProviderPort must not be null");
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
    }

    /**
     * 查詢目前金鑰保險箱之即時狀態（{@code UNINITIALIZED}／{@code SEALED}／{@code UNSEALED}）與解封分片進度。
     *
     * <p>本操作為純唯讀查詢，不產生任何狀態變更或快取異動。
     *
     * @param query 保險箱狀態查詢物件
     * @return {@link BarrierStatusGottenView}（含狀態、累計進度、解封門檻與分片總數）
     */
    @Override
    public BarrierStatusGottenView getStatus(GetBarrierStatusQuery query) {
        Objects.requireNonNull(query, "query must not be null");
        BarrierProviderStatusGottenResult providerStatus = barrierProviderPort.getStatus();
        return assembler.toStatusGottenView(providerStatus);
    }
}
