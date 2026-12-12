package com.kms.module.application.port.in.envelope;

import com.kms.module.application.shared.command.envelope.OpenDataCommand;
import com.kms.module.application.shared.dto.envelope.DataOpenedResult;

/**
 * 單筆信封解密 Inbound Port（UseCase）。
 *
 * <p>解析 {@code kms:v1:...} 信封標頭、呼叫底層引擎解開密文 DEK、核對 BoundAAD 與本地 AES-256-GCM 驗章，
 * 並於 {@code finally} 強制清零暫存 DEK。
 */
public interface OpenDataUseCase {

    /**
     * 解密單筆信封密文字串。
     *
     * @param command 信封解密命令物件
     * @return {@link DataOpenedResult}
     */
    DataOpenedResult open(OpenDataCommand command);
}
