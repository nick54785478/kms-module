package com.kms.module.application.shared.command.routing;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;

/**
 * 動態切換主力寫入後端引擎命令物件（CQRS Command）。
 *
 * @param targetProviderId 欲切換為新主力寫入目標之後端引擎識別（不可為空白）
 */
public record SwitchPrimaryBackendCommand(String targetProviderId) {

    /**
     * 建構期驗證目標引擎識別非空並去除前後空白。
     */
    public SwitchPrimaryBackendCommand {
        if (targetProviderId == null || targetProviderId.isBlank()) {
            throw new InvalidKmsArgumentException("targetProviderId must not be null or blank");
        }
        targetProviderId = targetProviderId.trim();
    }
}
