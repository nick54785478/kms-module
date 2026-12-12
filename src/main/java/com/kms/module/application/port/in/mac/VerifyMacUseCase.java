package com.kms.module.application.port.in.mac;

import com.kms.module.application.shared.command.mac.VerifyMacCommand;
import com.kms.module.application.shared.dto.mac.MacVerifiedResult;

/**
 * 訊息驗證碼（HMAC）常數時間驗證 Inbound Port（UseCase）。
 *
 * <p>驗證原始資料與 HMAC 標籤是否相符，支援金鑰輪換期間以明確版本路徑驗證歷史版本 MAC。
 */
public interface VerifyMacUseCase {

    /**
     * 以常數時間比對驗證資料與 HMAC 標籤。
     *
     * @param command HMAC 驗證命令物件
     * @return {@link MacVerifiedResult}
     */
    MacVerifiedResult macVerify(VerifyMacCommand command);
}
