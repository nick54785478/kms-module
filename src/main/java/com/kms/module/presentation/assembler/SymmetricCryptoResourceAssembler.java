package com.kms.module.presentation.assembler;

import com.kms.module.application.shared.command.crypto.DecryptDataCommand;
import com.kms.module.application.shared.command.crypto.EncryptDataCommand;
import com.kms.module.application.shared.command.crypto.RewrapCiphertextCommand;
import com.kms.module.application.shared.dto.crypto.CiphertextRewrappedResult;
import com.kms.module.application.shared.dto.crypto.DataDecryptedResult;
import com.kms.module.application.shared.dto.crypto.DataEncryptedResult;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.AadContext;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.presentation.resource.in.crypto.DecryptDataResource;
import com.kms.module.presentation.resource.in.crypto.EncryptDataResource;
import com.kms.module.presentation.resource.in.crypto.RewrapCiphertextResource;
import com.kms.module.presentation.resource.out.crypto.CiphertextRewrappedResource;
import com.kms.module.presentation.resource.out.crypto.DataDecryptedResource;
import com.kms.module.presentation.resource.out.crypto.DataEncryptedResource;
import java.util.Arrays;
import java.util.Base64;

/**
 * 對稱加解密表現層與應用層防腐轉換器（ACL Assembler）。
 */
public class SymmetricCryptoResourceAssembler {

    /**
     * 轉換加密請求資源為命令物件，並立即清零 Base64 解碼之中間位元組緩衝區。
     *
     * @param resource 加密請求載體
     * @return {@link EncryptDataCommand}
     */
    public EncryptDataCommand toEncryptCommand(EncryptDataResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Encrypt request body must not be null");
        }
        if (resource.plaintextBase64() == null) {
            throw new InvalidKmsArgumentException("plaintextBase64 must not be null");
        }
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(resource.plaintextBase64().trim());
        } catch (IllegalArgumentException ex) {
            throw new InvalidKmsArgumentException("plaintextBase64 is not valid Base64");
        }
        SecretBytes plaintext;
        try {
            plaintext = SecretBytes.fromBytes(decoded);
        } finally {
            Arrays.fill(decoded, (byte) 0);
        }
        try {
            return new EncryptDataCommand(
                    KeyRef.parse(resource.keyRef()),
                    plaintext,
                    AadContext.of(resource.aad())
            );
        } catch (RuntimeException ex) {
            plaintext.zeroize();
            throw ex;
        }
    }

    /**
     * 轉換解密請求資源為命令物件。
     *
     * @param resource 解密請求載體
     * @return {@link DecryptDataCommand}
     */
    public DecryptDataCommand toDecryptCommand(DecryptDataResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Decrypt request body must not be null");
        }
        return new DecryptDataCommand(resource.encodedCiphertext(), AadContext.of(resource.aad()));
    }

    /**
     * 轉換重加密請求資源為命令物件。
     *
     * @param resource 重加密請求載體
     * @return {@link RewrapCiphertextCommand}
     */
    public RewrapCiphertextCommand toRewrapCommand(RewrapCiphertextResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Rewrap request body must not be null");
        }
        KeyRef targetRef = (resource.targetKeyRef() == null || resource.targetKeyRef().isBlank())
                ? null
                : KeyRef.parse(resource.targetKeyRef());
        return new RewrapCiphertextCommand(resource.encodedCiphertext(), targetRef, AadContext.of(resource.aad()));
    }

    /**
     * 轉換加密結果 DTO 為表現層回應資源。
     *
     * @param result 加密結果 DTO
     * @return {@link DataEncryptedResource}
     */
    public DataEncryptedResource toEncryptedResource(DataEncryptedResult result) {
        return new DataEncryptedResource(
                result.encodedCiphertext(),
                result.keyRef(),
                result.keyVersion(),
                result.providerId()
        );
    }

    /**
     * 轉換解密結果 DTO 為表現層回應資源，並於轉換後立即清零 {@link SecretBytes}。
     *
     * @param result 解密結果 DTO
     * @return {@link DataDecryptedResource}
     */
    public DataDecryptedResource toDecryptedResource(DataDecryptedResult result) {
        try (SecretBytes plaintext = result.plaintext()) {
            String plaintextB64 = plaintext.expose(bytes -> Base64.getEncoder().encodeToString(bytes));
            return new DataDecryptedResource(
                    plaintextB64,
                    result.keyRef(),
                    result.keyVersion(),
                    result.providerId()
            );
        }
    }

    /**
     * 轉換重加密結果 DTO 為表現層回應資源。
     *
     * @param result 重加密結果 DTO
     * @return {@link CiphertextRewrappedResource}
     */
    public CiphertextRewrappedResource toRewrappedResource(CiphertextRewrappedResult result) {
        return new CiphertextRewrappedResource(
                result.encodedCiphertext(),
                result.keyRef(),
                result.previousKeyVersion(),
                result.newKeyVersion(),
                result.providerId(),
                result.plaintextExposed()
        );
    }
}
