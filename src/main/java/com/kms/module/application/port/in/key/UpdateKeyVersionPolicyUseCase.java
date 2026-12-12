package com.kms.module.application.port.in.key;

import com.kms.module.application.shared.command.key.UpdateKeyVersionPolicyCommand;
import com.kms.module.application.shared.dto.key.KeyVersionPolicyUpdatedResult;

/**
 * 調整金鑰最低解密與加密版本門檻策略之業務合約（Application Inbound Port / Use Case）。
 */
public interface UpdateKeyVersionPolicyUseCase {

    /**
     * 調整指定金鑰之最低允許解密／加密版本門檻，並同步清理相關本地快取與寫入稽核紀錄。
     *
     * @param command 調整版本門檻策略命令
     * @return {@link KeyVersionPolicyUpdatedResult} 更新後之版本門檻摘要
     */
    KeyVersionPolicyUpdatedResult updateKeyVersionPolicy(UpdateKeyVersionPolicyCommand command);
}
