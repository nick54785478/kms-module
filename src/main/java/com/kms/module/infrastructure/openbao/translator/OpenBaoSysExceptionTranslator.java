package com.kms.module.infrastructure.openbao.translator;

import com.kms.module.application.shared.exception.BarrierAlreadyInitializedException;
import com.kms.module.application.shared.exception.BarrierNotInitializedException;
import com.kms.module.application.shared.exception.BarrierSealedException;
import com.kms.module.application.shared.exception.InvalidUnsealCredentialException;
import com.kms.module.application.shared.exception.KmsEngineUnavailableException;
import com.kms.module.application.shared.exception.KmsException;
import java.util.Locale;

/**
 * OpenBao 系統 API 異常轉換器。
 *
 * <p>將底層 {@code spring-vault-core} 或 HTTP 異常統一翻譯為標準、脫敏且具明確重試語意的
 * {@link KmsException} 子類別，避免洩漏 OpenBao 內部錯誤細節給上層呼叫者。
 */
public class OpenBaoSysExceptionTranslator {

    /**
     * 將底層 OpenBao 執行期異常翻譯為標準 {@link KmsException}。
     *
     * @param operation 發生異常的操作名稱
     * @param cause     底層異常
     * @return 對應的 {@link KmsException}
     */
    public KmsException translate(String operation, RuntimeException cause) {
        if (cause instanceof KmsException kmsException) {
            return kmsException;
        }

        String rawMessage = cause.getMessage() == null ? "" : cause.getMessage().toLowerCase(Locale.ROOT);

        if (rawMessage.contains("already initialized")) {
            return new BarrierAlreadyInitializedException("OpenBao barrier is already initialized");
        }
        if (rawMessage.contains("not initialized")) {
            return new BarrierNotInitializedException("OpenBao barrier is not initialized");
        }
        if (rawMessage.contains("sealed")) {
            return new BarrierSealedException("OpenBao barrier is sealed");
        }
        if (rawMessage.contains("invalid") || rawMessage.contains("failed to decrypt")
                || rawMessage.contains("mismatch") || rawMessage.contains("cannot decode")) {
            return new InvalidUnsealCredentialException("OpenBao rejected the provided unseal credential", cause);
        }

        return new KmsEngineUnavailableException(
                "OpenBao sys operation failed or is temporarily unavailable: " + operation,
                cause
        );
    }
}
