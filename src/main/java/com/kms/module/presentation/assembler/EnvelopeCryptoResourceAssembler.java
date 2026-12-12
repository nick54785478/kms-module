package com.kms.module.presentation.assembler;

import com.kms.module.application.shared.command.envelope.OpenDataCommand;
import com.kms.module.application.shared.command.envelope.OpenStreamCommand;
import com.kms.module.application.shared.command.envelope.SealDataCommand;
import com.kms.module.application.shared.command.envelope.SealStreamCommand;
import com.kms.module.application.shared.dto.envelope.DataOpenedResult;
import com.kms.module.application.shared.dto.envelope.DataSealedResult;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.AadContext;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.presentation.resource.in.envelope.OpenDataResource;
import com.kms.module.presentation.resource.in.envelope.SealDataResource;
import com.kms.module.presentation.resource.out.envelope.DataOpenedResource;
import com.kms.module.presentation.resource.out.envelope.DataSealedResource;
import java.util.Arrays;
import java.util.Base64;

/**
 * 信封加密與串流表現層與應用層防腐轉換器（ACL Assembler）。
 */
public class EnvelopeCryptoResourceAssembler {

    /**
     * 轉換單筆信封加密請求資源為命令物件（安全解碼 Base64 並立即清零中間陣列）。
     *
     * @param resource 信封加密請求載體
     * @return {@link SealDataCommand}
     */
    public SealDataCommand toSealCommand(SealDataResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Seal request body must not be null");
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
            return new SealDataCommand(KeyRef.parse(resource.keyRef()), plaintext, AadContext.of(resource.aad()));
        } catch (RuntimeException ex) {
            plaintext.zeroize();
            throw ex;
        }
    }

    /**
     * 轉換單筆信封解密請求資源為命令物件。
     *
     * @param resource 信封解密請求載體
     * @return {@link OpenDataCommand}
     */
    public OpenDataCommand toOpenCommand(OpenDataResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Open request body must not be null");
        }
        return new OpenDataCommand(resource.encodedCiphertext(), AadContext.of(resource.aad()));
    }

    /**
     * 轉換串流加密查詢參數為命令物件。
     *
     * @param rawKeyRef      外層 KEK 邏輯金鑰路徑
     * @param chunkSizeBytes 選填之分塊大小（若為 {@code null} 使用預設 64 KiB）
     * @param aadKey         選填之 AAD 鍵名
     * @param aadValue       選填之 AAD 值
     * @return {@link SealStreamCommand}
     */
    public SealStreamCommand toSealStreamCommand(
            String rawKeyRef,
            Integer chunkSizeBytes,
            String aadKey,
            String aadValue
    ) {
        AadContext aad = parseOptionalSingleAad(aadKey, aadValue);
        int effectiveChunk = (chunkSizeBytes == null)
                ? SealStreamCommand.DEFAULT_CHUNK_SIZE_BYTES
                : chunkSizeBytes;
        return new SealStreamCommand(KeyRef.parse(rawKeyRef), aad, effectiveChunk);
    }

    /**
     * 轉換串流解密查詢參數為命令物件。
     *
     * @param aadKey   選填之 AAD 鍵名
     * @param aadValue 選填之 AAD 值
     * @return {@link OpenStreamCommand}
     */
    public OpenStreamCommand toOpenStreamCommand(String aadKey, String aadValue) {
        return new OpenStreamCommand(parseOptionalSingleAad(aadKey, aadValue));
    }

    /**
     * 轉換信封加密結果 DTO 為表現層回應資源。
     *
     * @param result 信封加密結果 DTO
     * @return {@link DataSealedResource}
     */
    public DataSealedResource toSealedResource(DataSealedResult result) {
        return new DataSealedResource(
                result.encodedCiphertext(),
                result.keyRef(),
                result.keyVersion(),
                result.providerId(),
                result.dekCacheHit()
        );
    }

    /**
     * 轉換信封解密結果 DTO 為表現層回應資源，並於轉換後立即清零 {@link SecretBytes}。
     *
     * @param result 信封解密結果 DTO
     * @return {@link DataOpenedResource}
     */
    public DataOpenedResource toOpenedResource(DataOpenedResult result) {
        try (SecretBytes plaintext = result.plaintext()) {
            String plaintextB64 = plaintext.expose(bytes -> Base64.getEncoder().encodeToString(bytes));
            return new DataOpenedResource(
                    plaintextB64,
                    result.keyRef(),
                    result.keyVersion(),
                    result.providerId()
            );
        }
    }

    private AadContext parseOptionalSingleAad(String aadKey, String aadValue) {
        if (aadKey == null || aadKey.isBlank()) {
            return AadContext.empty();
        }
        return AadContext.of(aadKey.trim(), aadValue == null ? "" : aadValue);
    }
}
