package com.kms.module.application.assembler;

import com.kms.module.application.shared.dto.barrier.BarrierInitializedResult;
import com.kms.module.application.shared.dto.barrier.BarrierRekeyedResult;
import com.kms.module.application.shared.dto.barrier.BarrierSealedResult;
import com.kms.module.application.shared.dto.barrier.BarrierStatus;
import com.kms.module.application.shared.dto.barrier.BarrierUnsealedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderRekeyedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderStatusGottenResult;
import com.kms.module.application.shared.view.barrier.BarrierStatusGottenView;
import java.util.List;
import java.util.Objects;

/**
 * 保險箱應用層結果組裝器（Assembler）。
 *
 * <p>遵循單一職責原則（SRP），集中負責將底層 Outbound Port 回傳之純資料載體
 * 轉換為對外 UseCase 的 Result DTO 與 Query View Projection，確保 DTO / View 本身保持純資料載體不含轉換邏輯。
 */
public class BarrierResultAssembler {

    /**
     * 將初始化載體組裝為 {@link BarrierInitializedResult}。
     *
     * @param payload 底層保險箱初始化載體
     * @return 對外初始化結果 DTO
     */
    public BarrierInitializedResult toInitializedResult(BarrierProviderInitializedResult payload) {
        Objects.requireNonNull(payload, "payload must not be null");
        return new BarrierInitializedResult(
                payload.status(),
                List.copyOf(payload.unsealShares()),
                payload.initialRootToken()
        );
    }

    /**
     * 將解封後狀態載體組裝為 {@link BarrierUnsealedResult}。
     *
     * @param statusPayload 底層保險箱狀態載體
     * @return 對外解封結果 DTO
     */
    public BarrierUnsealedResult toUnsealedResult(BarrierProviderStatusGottenResult statusPayload) {
        Objects.requireNonNull(statusPayload, "statusPayload must not be null");
        return new BarrierUnsealedResult(
                statusPayload.status(),
                statusPayload.progress(),
                statusPayload.threshold(),
                statusPayload.totalShares()
        );
    }

    /**
     * 組裝封存結果 {@link BarrierSealedResult}。
     *
     * @param status        封存後保險箱狀態
     * @param cachesCleared 是否已完成本地快取聯動清零
     * @return 對外封存結果 DTO
     */
    public BarrierSealedResult toSealedResult(BarrierStatus status, boolean cachesCleared) {
        Objects.requireNonNull(status, "status must not be null");
        return new BarrierSealedResult(status, cachesCleared);
    }

    /**
     * 將 Rekey 載體組裝為 {@link BarrierRekeyedResult}。
     *
     * @param payload 底層保險箱 Rekey 載體
     * @return 對外 Rekey 結果 DTO
     */
    public BarrierRekeyedResult toRekeyedResult(BarrierProviderRekeyedResult payload) {
        Objects.requireNonNull(payload, "payload must not be null");
        return new BarrierRekeyedResult(
                payload.status(),
                List.copyOf(payload.newUnsealShares()),
                payload.threshold(),
                payload.totalShares()
        );
    }

    /**
     * 將底層狀態載體組裝為 CQRS 唯讀投影 {@link BarrierStatusGottenView}。
     *
     * @param statusPayload 底層保險箱狀態載體
     * @return 對外狀態查詢投影視圖
     */
    public BarrierStatusGottenView toStatusGottenView(BarrierProviderStatusGottenResult statusPayload) {
        Objects.requireNonNull(statusPayload, "statusPayload must not be null");
        boolean initialized = statusPayload.status() != BarrierStatus.UNINITIALIZED;
        boolean sealed = statusPayload.status() != BarrierStatus.UNSEALED;
        return new BarrierStatusGottenView(
                statusPayload.status(),
                initialized,
                sealed,
                statusPayload.progress(),
                statusPayload.threshold(),
                statusPayload.totalShares()
        );
    }
}
