package com.kms.module.application.port.in.routing;

import com.kms.module.application.shared.query.routing.ListCryptoBackendsQuery;
import com.kms.module.application.shared.view.routing.CryptoBackendSearchedView;

/**
 * 查詢已註冊多後端加密引擎清單與保護等級狀態之業務合約（Application Inbound Port / Use Case）。
 */
public interface ListCryptoBackendsUseCase {

    /**
     * 查詢目前已註冊之 KMS 後端引擎、保護等級（SOFTWARE / HSM / EXTERNAL）、主力寫入標記與健康狀態。
     *
     * @param query 查詢條件（可選擇依保護等級過濾）
     * @return {@link CryptoBackendSearchedView}
     */
    CryptoBackendSearchedView listBackends(ListCryptoBackendsQuery query);
}
