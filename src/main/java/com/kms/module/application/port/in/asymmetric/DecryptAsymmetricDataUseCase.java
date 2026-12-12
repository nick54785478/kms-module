package com.kms.module.application.port.in.asymmetric;

import com.kms.module.application.shared.command.asymmetric.DecryptAsymmetricDataCommand;
import com.kms.module.application.shared.dto.asymmetric.AsymmetricDataDecryptedResult;

/**
 * 非對稱私鑰解密 Inbound Port（UseCase）。
 *
 * <p>提供外部客戶端以公開之 RSA 公鑰（{@code RSA-OAEP-2048-SHA256}）加密機密後，
 * 交由底層 OpenBao 私鑰於安全邊界內完成解密並以 {@code SecretBytes} 回傳。
 */
public interface DecryptAsymmetricDataUseCase {

    /**
     * 使用指定非對稱解密金鑰私鑰解開密文。
     *
     * @param command 非對稱解密命令物件
     * @return {@link AsymmetricDataDecryptedResult}
     */
    AsymmetricDataDecryptedResult asymmetricDecrypt(DecryptAsymmetricDataCommand command);
}
