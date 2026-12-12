package com.kms.module.application.shared.query.asymmetric;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.KeyRef;

/**
 * 查詢非對稱金鑰公鑰（PEM 與 DER）之查詢物件（CQRS Query）。
 *
 * @param keyRef 非對稱金鑰邏輯路徑（可附帶版本號；若省略則查詢最新版本之公鑰）
 */
public record GetPublicKeyQuery(KeyRef keyRef) {

    /**
     * 建構期驗證金鑰路徑不可為空。
     *
     * @throws InvalidKmsArgumentException 當 {@code keyRef} 為 {@code null} 時拋出
     */
    public GetPublicKeyQuery {
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
    }
}
