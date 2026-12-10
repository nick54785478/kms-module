package com.kms.module.application.port.in.barrier;

import com.kms.module.application.shared.exception.KmsEngineUnavailableException;
import com.kms.module.application.shared.query.barrier.GetBarrierStatusQuery;
import com.kms.module.application.shared.view.barrier.BarrierStatusGottenView;

/**
 * 查詢金鑰保險箱即時狀態之 Inbound Port（Use Case）。
 */
public interface GetBarrierStatusUseCase {

    /**
     * 查詢目前金鑰保險箱狀態、初始化標記、封存狀態與分片解封進度。
     *
     * @param query 查詢物件
     * @return 保險箱狀態查詢投影視圖
     * @throws KmsEngineUnavailableException 若底層引擎暫時無法連線
     */
    BarrierStatusGottenView getStatus(GetBarrierStatusQuery query);
}
