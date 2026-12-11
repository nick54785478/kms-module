package com.kms.module.infrastructure.openbao;

import com.kms.module.application.shared.exception.BarrierNotInitializedException;
import com.kms.module.application.shared.exception.BarrierSealedException;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.exception.KeyAlreadyExistsException;
import com.kms.module.application.shared.exception.KeyNotFoundException;
import com.kms.module.application.shared.exception.KeyVersionUnusableException;
import com.kms.module.application.shared.exception.KmsEngineUnavailableException;
import com.kms.module.application.shared.exception.KmsException;
import java.util.Locale;

/**
 * OpenBao Transit 金鑰管理異常轉換器。
 *
 * <p>將 {@code spring-vault-core} / OpenBao HTTP 例外翻譯為標準、脫敏之 {@link KmsException} 子類別。
 */
public class OpenBaoTransitExceptionTranslator {

    /**
     * 將底層 OpenBao Transit 例外翻譯為標準 {@link KmsException}。
     *
     * @param operation 操作名稱
     * @param cause     底層異常
     * @return 對應之 {@link KmsException}
     */
    public KmsException translate(String operation, RuntimeException cause) {
        if (cause instanceof KmsException kmsException) {
            return kmsException;
        }

        String rawMessage = cause.getMessage() == null ? "" : cause.getMessage().toLowerCase(Locale.ROOT);

        if (rawMessage.contains("sealed")) {
            return new BarrierSealedException("OpenBao barrier is sealed");
        }
        if (rawMessage.contains("not initialized")) {
            return new BarrierNotInitializedException("OpenBao barrier is not initialized");
        }
        if (rawMessage.contains("already exists")) {
            return new KeyAlreadyExistsException("Key already exists in OpenBao");
        }
        if (rawMessage.contains("unsupported path")) {
            return new KmsEngineUnavailableException(
                    "OpenBao Transit Secrets Engine is not enabled at the configured mount path",
                    cause
            );
        }
        if (rawMessage.contains("permission denied") || rawMessage.contains("missing client token")) {
            return new KmsEngineUnavailableException(
                    "OpenBao rejected authentication or policy permissions for operation: " + operation,
                    cause
            );
        }
        if (rawMessage.contains("not found") || rawMessage.contains("404") || rawMessage.contains("does not exist")) {
            return new KeyNotFoundException("Key not found in OpenBao");
        }
        if (rawMessage.contains("deletion is not allowed") || rawMessage.contains("cannot be deleted")) {
            return new KeyVersionUnusableException("Deletion is not allowed for this key in OpenBao");
        }
        if (rawMessage.contains("invalid") || rawMessage.contains("cannot be greater")
                || rawMessage.contains("must be") || rawMessage.contains("cannot be less")) {
            return new InvalidKmsArgumentException("OpenBao rejected key lifecycle request: " + operation);
        }

        return new KmsEngineUnavailableException(
                "OpenBao transit operation failed or is temporarily unavailable: " + operation,
                cause
        );
    }
}
