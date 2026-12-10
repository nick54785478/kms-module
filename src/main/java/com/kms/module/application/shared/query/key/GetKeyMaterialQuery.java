package com.kms.module.application.shared.query.key;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.KeyRef;

/**
 * 查詢單一邏輯金鑰詳細資訊之查詢物件（CQRS Query）。
 *
 * @param keyRef 邏輯金鑰路徑（若帶有版本號將自動取其正規化金鑰路徑）
 */
public record GetKeyMaterialQuery(KeyRef keyRef) {

    /**
     * 建構期驗證 {@code keyRef} 不可為空。
     */
    public GetKeyMaterialQuery {
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
    }
}
