package com.kms.module.application.port.out.barrier;

import com.kms.module.application.shared.dto.provider.BarrierProviderInitializedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderRekeyedResult;
import com.kms.module.application.shared.dto.provider.BarrierProviderStatusGottenResult;
import com.kms.module.application.shared.security.SecretBytes;

/**
 * 金鑰保險箱底層驅動之 Outbound Port（遵循 {@code N + Ver + Port} 命名規範）。
 *
 * <p>隔離底層基礎設施技術（如 OpenBao {@code /v1/sys/*} API 或測試用記憶體實作），
 * 所有方法簽章嚴禁出現任何框架或 HTTP 技術物件。
 */
public interface BarrierProviderPort {

    /**
     * 取得底層保險箱提供者識別名稱（例如 {@code openbao} 或 {@code in-memory}）。
     *
     * @return 提供者識別名稱
     */
    String providerId();

    /**
     * 初始化底層保險箱，產生根金鑰、解封分片與初始 Root Token。
     *
     * @param secretShares    分片總數
     * @param secretThreshold 解封門檻數
     * @return 初始化結果載體
     */
    BarrierProviderInitializedResult initialize(int secretShares, int secretThreshold);

    /**
     * 提交單份解封分片至底層保險箱。
     *
     * @param keyShare 解封分片安全容器
     * @return 提交後之最新狀態載體
     */
    BarrierProviderStatusGottenResult unseal(SecretBytes keyShare);

    /**
     * 封存鎖定底層保險箱，清除底層記憶體中之 Root Key。
     */
    void seal();

    /**
     * 於已解封狀態下更換底層保險箱之解封分片（Rekey）。
     *
     * @param secretShares    新分片總數
     * @param secretThreshold 新門檻數
     * @return Rekey 結果載體
     */
    BarrierProviderRekeyedResult rekey(int secretShares, int secretThreshold);

    /**
     * 查詢底層保險箱目前狀態與分片進度。
     *
     * @return 狀態載體
     */
    BarrierProviderStatusGottenResult getStatus();
}
