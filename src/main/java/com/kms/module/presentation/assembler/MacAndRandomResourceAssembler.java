package com.kms.module.presentation.assembler;

import com.kms.module.application.shared.command.mac.GenerateRandomBytesCommand;
import com.kms.module.application.shared.command.mac.SignMacCommand;
import com.kms.module.application.shared.command.mac.VerifyMacCommand;
import com.kms.module.application.shared.dto.mac.MacSignedResult;
import com.kms.module.application.shared.dto.mac.MacVerifiedResult;
import com.kms.module.application.shared.dto.mac.RandomBytesGeneratedResult;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.presentation.resource.in.mac.GenerateRandomBytesResource;
import com.kms.module.presentation.resource.in.mac.SignMacResource;
import com.kms.module.presentation.resource.in.mac.VerifyMacResource;
import com.kms.module.presentation.resource.out.mac.MacSignedResource;
import com.kms.module.presentation.resource.out.mac.MacVerifiedResource;
import com.kms.module.presentation.resource.out.mac.RandomBytesGeneratedResource;
import java.util.Base64;

/**
 * 訊息驗證碼（HMAC）與安全隨機數表現層防腐轉換器（ACL Assembler）。
 */
public class MacAndRandomResourceAssembler {

    /**
     * 轉換 HMAC 計算請求資源為命令物件。
     *
     * @param resource 計算請求載體
     * @return {@link SignMacCommand}
     */
    public SignMacCommand toSignMacCommand(SignMacResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("MAC sign request body must not be null");
        }
        return new SignMacCommand(KeyRef.parse(resource.keyRef()), decodeBase64Required(resource.dataBase64(), "dataBase64"));
    }

    /**
     * 轉換 HMAC 驗證請求資源為命令物件。
     *
     * @param resource 驗證請求載體
     * @return {@link VerifyMacCommand}
     */
    public VerifyMacCommand toVerifyMacCommand(VerifyMacResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("MAC verify request body must not be null");
        }
        return new VerifyMacCommand(
                KeyRef.parse(resource.keyRef()),
                decodeBase64Required(resource.dataBase64(), "dataBase64"),
                decodeBase64Required(resource.macBase64(), "macBase64")
        );
    }

    /**
     * 轉換安全隨機數請求資源為命令物件。
     *
     * @param resource 隨機數請求載體
     * @return {@link GenerateRandomBytesCommand}
     */
    public GenerateRandomBytesCommand toGenerateRandomCommand(GenerateRandomBytesResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Random bytes request body must not be null");
        }
        return new GenerateRandomBytesCommand(resource.lengthBytes(), resource.entropySource());
    }

    /**
     * 轉換 HMAC 計算結果 DTO 為回應資源。
     *
     * @param result HMAC 計算結果 DTO
     * @return {@link MacSignedResource}
     */
    public MacSignedResource toMacSignedResource(MacSignedResult result) {
        return new MacSignedResource(
                Base64.getEncoder().encodeToString(result.mac()),
                result.keyRef(),
                result.keyVersion(),
                result.algorithm().name(),
                result.providerId()
        );
    }

    /**
     * 轉換 HMAC 驗證結果 DTO 為回應資源。
     *
     * @param result HMAC 驗證結果 DTO
     * @return {@link MacVerifiedResource}
     */
    public MacVerifiedResource toMacVerifiedResource(MacVerifiedResult result) {
        return new MacVerifiedResource(
                result.valid(),
                result.keyRef(),
                result.keyVersion(),
                result.algorithm().name(),
                result.providerId()
        );
    }

    /**
     * 轉換隨機數結果 DTO 為回應資源並立即清零內部 {@link SecretBytes}。
     *
     * @param result 隨機數產生結果 DTO
     * @return {@link RandomBytesGeneratedResource}
     */
    public RandomBytesGeneratedResource toRandomBytesResource(RandomBytesGeneratedResult result) {
        try (SecretBytes random = result.randomBytes()) {
            String b64 = random.expose(bytes -> Base64.getEncoder().encodeToString(bytes));
            return new RandomBytesGeneratedResource(
                    b64,
                    result.lengthBytes(),
                    result.entropySource(),
                    result.providerId()
            );
        }
    }

    private byte[] decodeBase64Required(String raw, String fieldName) {
        if (raw == null) {
            throw new InvalidKmsArgumentException(fieldName + " must not be null");
        }
        try {
            return Base64.getDecoder().decode(raw.trim());
        } catch (IllegalArgumentException ex) {
            throw new InvalidKmsArgumentException(fieldName + " is not valid Base64");
        }
    }
}
