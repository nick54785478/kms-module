package com.kms.module.application.port.in.mac;

import com.kms.module.application.shared.command.mac.SignMacCommand;
import com.kms.module.application.shared.dto.mac.MacSignedResult;

/**
 * 訊息驗證碼（HMAC）計算 Inbound Port（UseCase）。
 *
 * <p>適用於內部 API / Webhook 高速防竄改認證與可搜尋加密盲索引（Blind Index），
 * 金鑰全程留置於底層 OpenBao / 安全引擎內。
 */
public interface SignMacUseCase {

    /**
     * 使用指定 HMAC 金鑰計算訊息驗證碼標籤。
     *
     * @param command HMAC 計算命令物件
     * @return {@link MacSignedResult}
     */
    MacSignedResult macSign(SignMacCommand command);
}
