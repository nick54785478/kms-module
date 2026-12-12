package com.kms.module.application.shared.command.envelope;

import com.kms.module.application.shared.security.AadContext;

/**
 * 大檔案串流分塊解密命令物件（CQRS Command）。
 *
 * @param aad 解密驗證用之業務 AAD 上下文（須與串流加密時完全一致）
 */
public record OpenStreamCommand(AadContext aad) {

    /**
     * 建構期正規化空值為 {@link AadContext#empty()}。
     */
    public OpenStreamCommand {
        aad = (aad == null) ? AadContext.empty() : aad;
    }
}
