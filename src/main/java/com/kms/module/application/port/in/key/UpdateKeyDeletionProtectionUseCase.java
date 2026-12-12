package com.kms.module.application.port.in.key;

import com.kms.module.application.shared.command.key.UpdateKeyDeletionProtectionCommand;
import com.kms.module.application.shared.dto.key.KeyDeletionProtectionUpdatedResult;

/**
 * 調整金鑰刪除保護開關（{@code deletionAllowed}）之業務合約（Application Inbound Port / Use Case）。
 */
public interface UpdateKeyDeletionProtectionUseCase {

    /**
     * 開啟或關閉指定金鑰之刪除保護開關，並同步清理相關本地快取與寫入高風險稽核紀錄。
     *
     * @param command 調整刪除保護開關命令
     * @return {@link KeyDeletionProtectionUpdatedResult} 更新後之刪除保護狀態摘要
     */
    KeyDeletionProtectionUpdatedResult updateKeyDeletionProtection(UpdateKeyDeletionProtectionCommand command);
}
