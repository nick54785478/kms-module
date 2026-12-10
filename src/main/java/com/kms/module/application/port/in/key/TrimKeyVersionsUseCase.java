package com.kms.module.application.port.in.key;

import com.kms.module.application.shared.command.key.TrimKeyVersionsCommand;
import com.kms.module.application.shared.dto.key.KeyVersionsTrimmedResult;

/**
 * 裁剪並徹底抹除低於指定門檻之舊金鑰版本材料之 Inbound Port（Use Case）。
 */
public interface TrimKeyVersionsUseCase {

    /**
     * 不可逆抹除低於 {@code minAvailableVersion} 之舊版本材料並失效快取。
     *
     * @param command 裁剪版本命令
     * @return 裁剪結果 DTO
     */
    KeyVersionsTrimmedResult trimKeyVersions(TrimKeyVersionsCommand command);
}
