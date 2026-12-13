package com.kms.module.infrastructure.openbao.client;

import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderRekeyedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderStatusGottenResult;
import com.kms.module.application.shared.security.SecretBytes;

/**
 * OpenBao 系統層級 API（{@code /v1/sys/*}）技術客戶端介面。
 *
 * <p>封裝所有與 OpenBao Sys 端點之通訊細節，由 {@link com.kms.module.infrastructure.adapter.OpenBaoBarrierProviderAdapter}
 * 協調呼叫，使基礎設施層易於替換實作並進行單元測試。
 */
public interface OpenBaoSysClient {

    /**
     * 呼叫 OpenBao {@code POST /v1/sys/init} 初始化保險箱。
     *
     * @param secretShares    分片總數
     * @param secretThreshold 解封門檻數
     * @return 初始化結果載體
     */
    BarrierProviderInitializedResult initialize(int secretShares, int secretThreshold);

    /**
     * 呼叫 OpenBao {@code POST /v1/sys/unseal} 提交單份解封分片。
     *
     * @param keyShare 解封分片安全容器
     * @return 解封後之保險箱狀態載體
     */
    BarrierProviderStatusGottenResult unseal(SecretBytes keyShare);

    /**
     * 呼叫 OpenBao {@code POST /v1/sys/seal} 封存保險箱。
     */
    void seal();

    /**
     * 呼叫 OpenBao {@code /v1/sys/rekey/*} 啟動並完成 Rekey 流程。
     *
     * @param secretShares    新分片總數
     * @param secretThreshold 新門檻數
     * @return Rekey 結果載體
     */
    BarrierProviderRekeyedResult rekey(int secretShares, int secretThreshold);

    /**
     * 呼叫 OpenBao {@code GET /v1/sys/init} 與 {@code GET /v1/sys/seal-status} 查詢保險箱狀態。
     *
     * @return 保險箱狀態載體
     */
    BarrierProviderStatusGottenResult getStatus();
}
