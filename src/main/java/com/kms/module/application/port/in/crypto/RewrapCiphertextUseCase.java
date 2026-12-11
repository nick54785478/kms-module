package com.kms.module.application.port.in.crypto;

import com.kms.module.application.shared.command.crypto.RewrapCiphertextCommand;
import com.kms.module.application.shared.dto.crypto.CiphertextRewrappedResult;

/**
 * 無明文重加密／版本升級 Inbound Port（UseCase）。
 *
 * <p>於金鑰輪換後將既有舊版密文升級至最新版本（同金鑰透過 OpenBao 原生 {@code /rewrap} 全程零明文暴露），
 * 或安全遷移至指定之目標對稱金鑰。
 */
public interface RewrapCiphertextUseCase {

    /**
     * 將既有 {@code kms:v1:...} 密文升級至最新金鑰版本或遷移至目標金鑰。
     *
     * @param command 重加密命令物件
     * @return 升級後之 {@link CiphertextRewrappedResult}
     */
    CiphertextRewrappedResult rewrap(RewrapCiphertextCommand command);
}
