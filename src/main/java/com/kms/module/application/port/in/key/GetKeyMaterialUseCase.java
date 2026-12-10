package com.kms.module.application.port.in.key;

import com.kms.module.application.shared.query.key.GetKeyMaterialQuery;
import com.kms.module.application.shared.view.key.KeyMaterialGottenView;

/**
 * 查詢單一邏輯金鑰詳細資訊之 Inbound Port（Use Case）。
 */
public interface GetKeyMaterialUseCase {

    /**
     * 查詢邏輯金鑰規格、版本清單、門檻策略與公鑰資訊。
     *
     * @param query 查詢物件
     * @return 唯讀金鑰詳細投影視圖
     */
    KeyMaterialGottenView getKey(GetKeyMaterialQuery query);
}
