package com.kms.module.infrastructure.openbao.translator;

import com.kms.module.application.shared.exception.BarrierNotInitializedException;
import com.kms.module.application.shared.exception.BarrierSealedException;
import com.kms.module.application.shared.exception.IntegrityCheckFailedException;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.exception.KeyAlreadyExistsException;
import com.kms.module.application.shared.exception.KeyNotFoundException;
import com.kms.module.application.shared.exception.KeyVersionUnusableException;
import com.kms.module.application.shared.exception.KmsEngineUnavailableException;
import com.kms.module.application.shared.exception.KmsException;
import com.kms.module.application.shared.exception.PurposeMismatchException;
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
        if (rawMessage.contains("message authentication failed")
                || rawMessage.contains("invalid ciphertext")
                || rawMessage.contains("unable to decrypt")
                || rawMessage.contains("could not decrypt")
                || rawMessage.contains("could not verify")) {
            return new IntegrityCheckFailedException("OpenBao rejected ciphertext integrity or AAD verification", cause);
        }
        if (rawMessage.contains("encryption not supported")
                || rawMessage.contains("decryption not supported")
                || rawMessage.contains("does not support encryption")) {
            return new PurposeMismatchException("Target OpenBao key does not support symmetric encryption/decryption");
        }
        if (rawMessage.contains("deletion is not allowed")
                || rawMessage.contains("cannot be deleted")
                || rawMessage.contains("disallowed by policy")
                || rawMessage.contains("min_decryption_version")
                || rawMessage.contains("version is too old")
                || rawMessage.contains("trimmed")) {
            return new KeyVersionUnusableException("Requested OpenBao key version is unusable or disallowed");
        }
        if (rawMessage.contains("does not allow rotation")
                || rawMessage.contains("rotation is not allowed")
                || rawMessage.contains("cannot be rotated")) {
            return new InvalidKmsArgumentException("Automatic rotation is disabled for this imported BYOK key");
        }
        if (rawMessage.contains("cannot import")
                || rawMessage.contains("not an imported key")
                || rawMessage.contains("key was not imported")) {
            return new InvalidKmsArgumentException("Cannot import BYOK version into a non-imported key");
        }
        if (rawMessage.contains("invalid")
                || rawMessage.contains("cannot be greater")
                || rawMessage.contains("must be")
                || rawMessage.contains("cannot be less")
                || rawMessage.contains("status 400")
                || rawMessage.contains("400 bad request")) {
            return new InvalidKmsArgumentException("OpenBao rejected key lifecycle request: " + operation);
        }

        return new KmsEngineUnavailableException(
                "OpenBao transit operation failed or is temporarily unavailable: " + operation,
                cause
        );
    }
}
