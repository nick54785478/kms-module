package com.kms.module.application.port.in.key;

import com.kms.module.application.shared.query.key.ListKeyMaterialsQuery;
import com.kms.module.application.shared.view.key.KeyMaterialSearchedView;

/**
 * 查詢邏輯金鑰清單之 Inbound Port（Use Case）。
 */
public interface ListKeyMaterialsUseCase {

    /**
     * 依選填前綴條件列出邏輯金鑰路徑清單。
     *
     * @param query 查詢物件
     * @return 唯讀金鑰清單投影視圖
     */
    KeyMaterialSearchedView listKeys(ListKeyMaterialsQuery query);
}
