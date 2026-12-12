package com.kms.module.application.port.in.asymmetric;

import com.kms.module.application.shared.query.asymmetric.GetPublicKeyQuery;
import com.kms.module.application.shared.view.asymmetric.PublicKeyGottenView;

/**
 * 非對稱公鑰匯出查詢 Inbound Port（UseCase）。
 *
 * <p>統一將底層公鑰正規化為標準 X.509 SubjectPublicKeyInfo PEM 與 DER 格式（包含將 OpenBao
 * 原始 32-byte Ed25519 公鑰封裝為 RFC 8410 X.509 PEM/DER），供外部 OpenSSL / Nimbus JOSE 直接驗章。
 */
public interface GetPublicKeyUseCase {

    /**
     * 取得指定非對稱金鑰版本（或最新版本）之標準 X.509 公鑰投影視圖。
     *
     * @param query 公鑰查詢物件
     * @return {@link PublicKeyGottenView}
     */
    PublicKeyGottenView getPublicKey(GetPublicKeyQuery query);
}
