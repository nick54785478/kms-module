package com.kms.module.application.port.in.routing;

import com.kms.module.application.shared.command.routing.MigrateCiphertextBackendCommand;
import com.kms.module.application.shared.dto.routing.CiphertextMigratedResult;

/**
 * 跨後端密文零停機遷移之業務合約（Application Inbound Port / Use Case）。
 */
public interface MigrateCiphertextBackendUseCase {

    /**
     * 自動辨識既有 {@code kms:v1:...} 密文（對稱直接密文或單筆信封密文）之來源後端引擎，
     * 透過雙讀解密後以目標後端引擎與目標金鑰重新封裝，並於受控記憶體立即清零明文。
     *
     * @param command 跨後端密文遷移命令
     * @return {@link CiphertextMigratedResult}
     */
    CiphertextMigratedResult migrateCiphertext(MigrateCiphertextBackendCommand command);
}
