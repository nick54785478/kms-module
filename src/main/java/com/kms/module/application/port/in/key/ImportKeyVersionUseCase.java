package com.kms.module.application.port.in.key;

import com.kms.module.application.shared.command.key.ImportKeyVersionCommand;
import com.kms.module.application.shared.dto.key.KeyVersionImportedResult;

/**
 * BYOK 外部自有金鑰匯入之 Inbound Port（Use Case）。
 */
public interface ImportKeyVersionUseCase {

    /**
     * 安全包裹並匯入外部自有金鑰材料（完成後強制清零輸入 {@code SecretBytes}）。
     *
     * @param command BYOK 匯入命令
     * @return 匯入完成結果 DTO
     */
    KeyVersionImportedResult importKeyVersion(ImportKeyVersionCommand command);
}
