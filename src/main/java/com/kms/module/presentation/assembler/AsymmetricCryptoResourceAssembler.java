package com.kms.module.presentation.assembler;

import com.kms.module.application.shared.command.asymmetric.DecryptAsymmetricDataCommand;
import com.kms.module.application.shared.command.asymmetric.SignDataCommand;
import com.kms.module.application.shared.command.asymmetric.VerifySignatureCommand;
import com.kms.module.application.shared.dto.asymmetric.AsymmetricDataDecryptedResult;
import com.kms.module.application.shared.dto.asymmetric.DataSignedResult;
import com.kms.module.application.shared.dto.asymmetric.SignatureVerifiedResult;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.query.asymmetric.GetPublicKeyQuery;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.application.shared.view.asymmetric.PublicKeyGottenView;
import com.kms.module.presentation.resource.in.asymmetric.DecryptAsymmetricDataResource;
import com.kms.module.presentation.resource.in.asymmetric.SignDataResource;
import com.kms.module.presentation.resource.in.asymmetric.VerifySignatureResource;
import com.kms.module.presentation.resource.out.asymmetric.AsymmetricDataDecryptedResource;
import com.kms.module.presentation.resource.out.asymmetric.DataSignedResource;
import com.kms.module.presentation.resource.out.asymmetric.PublicKeyRetrievedResource;
import com.kms.module.presentation.resource.out.asymmetric.SignatureVerifiedResource;
import java.util.Base64;

/**
 * 非對稱加密與數位簽章表現層與應用層防腐轉換器（ACL Assembler）。
 */
public class AsymmetricCryptoResourceAssembler {

    /**
     * 轉換簽章請求資源為命令物件。
     *
     * @param resource 簽章請求載體
     * @return {@link SignDataCommand}
     */
    public SignDataCommand toSignCommand(SignDataResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Sign request body must not be null");
        }
        byte[] data = decodeBase64Required(resource.dataBase64(), "dataBase64");
        return new SignDataCommand(KeyRef.parse(resource.keyRef()), data, Boolean.TRUE.equals(resource.prehashed()));
    }

    /**
     * 轉換驗章請求資源為命令物件。
     *
     * @param resource 驗章請求載體
     * @return {@link VerifySignatureCommand}
     */
    public VerifySignatureCommand toVerifyCommand(VerifySignatureResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Verify request body must not be null");
        }
        byte[] data = decodeBase64Required(resource.dataBase64(), "dataBase64");
        byte[] signature = decodeBase64Required(resource.signatureBase64(), "signatureBase64");
        return new VerifySignatureCommand(
                KeyRef.parse(resource.keyRef()),
                data,
                signature,
                Boolean.TRUE.equals(resource.prehashed())
        );
    }

    /**
     * 轉換公鑰查詢參數為查詢物件。
     *
     * @param rawKeyRef 金鑰邏輯路徑（可含版本號）
     * @return {@link GetPublicKeyQuery}
     */
    public GetPublicKeyQuery toPublicKeyQuery(String rawKeyRef) {
        return new GetPublicKeyQuery(KeyRef.parse(rawKeyRef));
    }

    /**
     * 轉換非對稱解密請求資源為命令物件。
     *
     * @param resource 非對稱解密請求載體
     * @return {@link DecryptAsymmetricDataCommand}
     */
    public DecryptAsymmetricDataCommand toDecryptCommand(DecryptAsymmetricDataResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Asymmetric decrypt request body must not be null");
        }
        byte[] ciphertext = decodeBase64Required(resource.ciphertextBase64(), "ciphertextBase64");
        return new DecryptAsymmetricDataCommand(KeyRef.parse(resource.keyRef()), ciphertext);
    }

    /**
     * 轉換簽章結果 DTO 為回應資源。
     *
     * @param result 簽章結果 DTO
     * @return {@link DataSignedResource}
     */
    public DataSignedResource toSignedResource(DataSignedResult result) {
        return new DataSignedResource(
                Base64.getEncoder().encodeToString(result.signature()),
                result.keyRef(),
                result.keyVersion(),
                result.algorithm().name(),
                result.providerId()
        );
    }

    /**
     * 轉換驗章結果 DTO 為回應資源。
     *
     * @param result 驗章結果 DTO
     * @return {@link SignatureVerifiedResource}
     */
    public SignatureVerifiedResource toVerifiedResource(SignatureVerifiedResult result) {
        return new SignatureVerifiedResource(
                result.valid(),
                result.keyRef(),
                result.keyVersion(),
                result.algorithm().name(),
                result.providerId(),
                result.publicKeyCacheHit()
        );
    }

    /**
     * 轉換公鑰投影視圖為回應資源。
     *
     * @param view 公鑰查詢投影視圖
     * @return {@link PublicKeyRetrievedResource}
     */
    public PublicKeyRetrievedResource toPublicKeyResource(PublicKeyGottenView view) {
        return new PublicKeyRetrievedResource(
                view.keyRef(),
                view.keyVersion(),
                view.algorithm().name(),
                view.purpose().name(),
                view.pem(),
                Base64.getEncoder().encodeToString(view.der()),
                view.providerId(),
                view.cacheHit()
        );
    }

    /**
     * 轉換非對稱解密結果 DTO 為回應資源並立即清零明文 {@link SecretBytes}。
     *
     * @param result 非對稱解密結果 DTO
     * @return {@link AsymmetricDataDecryptedResource}
     */
    public AsymmetricDataDecryptedResource toDecryptedResource(AsymmetricDataDecryptedResult result) {
        try (SecretBytes plaintext = result.plaintext()) {
            String ptB64 = plaintext.expose(bytes -> Base64.getEncoder().encodeToString(bytes));
            return new AsymmetricDataDecryptedResource(
                    ptB64,
                    result.keyRef(),
                    result.keyVersion(),
                    result.algorithm().name(),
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
