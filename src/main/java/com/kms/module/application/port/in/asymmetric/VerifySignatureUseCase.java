package com.kms.module.application.port.in.asymmetric;

import com.kms.module.application.shared.command.asymmetric.VerifySignatureCommand;
import com.kms.module.application.shared.dto.asymmetric.SignatureVerifiedResult;

/**
 * 非對稱數位簽章驗證 Inbound Port（UseCase）。
 *
 * <p>優先自本地 Caffeine 公鑰快取取得標準 X.509 公鑰並於 JVM 本地透過 JDK {@code Signature}
 * 高速驗章，達到零遠端網路 RTT 與零 OpenBao 驗章負載。
 */
public interface VerifySignatureUseCase {

    /**
     * 驗證資料與數位簽章是否有效且未遭竄改。
     *
     * @param command 驗章命令物件
     * @return {@link SignatureVerifiedResult}
     */
    SignatureVerifiedResult verify(VerifySignatureCommand command);
}
