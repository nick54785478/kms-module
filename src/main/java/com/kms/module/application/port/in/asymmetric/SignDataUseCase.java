package com.kms.module.application.port.in.asymmetric;

import com.kms.module.application.shared.command.asymmetric.SignDataCommand;
import com.kms.module.application.shared.dto.asymmetric.DataSignedResult;

/**
 * 非對稱數位簽章 Inbound Port（UseCase）。
 *
 * <p>私鑰全程留置於底層 OpenBao / 安全引擎內完成簽章（支援 {@code ED25519}、{@code EC_P256_SHA256}
 * 與 {@code RSA_PSS_2048_SHA256}），私鑰絕不進入應用程式 JVM 記憶體。
 */
public interface SignDataUseCase {

    /**
     * 使用指定非對稱簽章金鑰簽署資料或雜湊摘要。
     *
     * @param command 簽章命令物件
     * @return {@link DataSignedResult}
     */
    DataSignedResult sign(SignDataCommand command);
}
