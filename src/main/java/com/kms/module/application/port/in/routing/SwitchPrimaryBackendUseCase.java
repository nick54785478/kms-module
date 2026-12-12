package com.kms.module.application.port.in.routing;

import com.kms.module.application.shared.command.routing.SwitchPrimaryBackendCommand;
import com.kms.module.application.shared.dto.routing.PrimaryBackendSwitchedResult;

/**
 * 動態切換主力寫入後端引擎之業務合約（Application Inbound Port / Use Case）。
 */
public interface SwitchPrimaryBackendUseCase {

    /**
     * 將系統主力寫入引擎切換至指定之已註冊後端，同步清零本地安全快取並記錄稽核事件。
     *
     * <p>切換後新加密／封裝請求將寫入新主力引擎；歷史舊引擎產出之 {@code kms:v1:...} 密文
     * 仍可經由雙讀路由透明解密，實現零停機跨後端遷移。
     *
     * @param command 切換主力引擎命令
     * @return {@link PrimaryBackendSwitchedResult}
     */
    PrimaryBackendSwitchedResult switchPrimaryBackend(SwitchPrimaryBackendCommand command);
}
